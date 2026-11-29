// Command graphnet-benchsrv runs a synthetic in-memory 4-node GraphNet mesh
// and local control plane on 127.0.0.1 for client throughput and memory-footprint
// benchmarks. All keys, certificates, and addresses (RFC 2544 198.18.0.0/24)
// are strictly synthetic.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/eddiexyang/graphnet/internal/agent"
	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/controltransport"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/pki"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/store"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type benchLink struct {
	*channel.Endpoint
	mu       sync.Mutex
	verified atomic.Bool
}

func (l *benchLink) Capabilities() stack.LinkEndpointCapabilities {
	caps := l.Endpoint.Capabilities()
	if l.verified.Load() {
		caps |= stack.CapabilityRXChecksumOffload
	}
	return caps
}

func (l *benchLink) inject(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer, verified bool) {
	l.mu.Lock()
	l.verified.Store(verified)
	l.Endpoint.InjectInbound(proto, pkt)
	l.verified.Store(false)
	l.mu.Unlock()
}

type benchTun struct {
	cfg   tunnel.Config
	stack *stack.Stack
	link  *benchLink
	ctx   context.Context
	stop  context.CancelFunc
}

func newBenchTun(cfg tunnel.Config) (*benchTun, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	rcvOpt := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 4 << 20, Max: 16 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvOpt)
	sndOpt := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 4 << 20, Max: 16 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndOpt)
	ep := &benchLink{Endpoint: channel.New(4096, uint32(cfg.MTU), "")}
	ep.SupportedGSOKind = stack.HostGSOSupported
	if err := s.CreateNIC(1, ep); err != nil {
		cancel()
		return nil, fmt.Errorf("create nic: %s", err)
	}
	addr := cfg.Address.Addr().As4()
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(addr),
			PrefixLen: cfg.Address.Bits(),
		},
	}, stack.AddressProperties{}); err != nil {
		cancel()
		return nil, fmt.Errorf("add addr: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return &benchTun{cfg: cfg, stack: s, link: ep, ctx: ctx, stop: cancel}, nil
}

func (b *benchTun) Name() string                  { return "bench0" }
func (b *benchTun) Configuration() tunnel.Config { return b.cfg }

func copyPacketViews(dst []byte, pkt *stack.PacketBuffer) int {
	copied := 0
	for _, v := range pkt.AsSlices() {
		copied += copy(dst[copied:], v)
	}
	return copied
}

func (b *benchTun) Read(p []byte) (int, error) {
	pkt := b.link.ReadContext(b.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	defer pkt.DecRef()
	return copyPacketViews(p, pkt), nil
}

func (b *benchTun) ReadOwnedOffloadBatch(buffers [][]byte, sizes, segmentSizes []int, owners []*stack.PacketBuffer) (int, error) {
	pkt := b.link.ReadContext(b.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	defer pkt.DecRef()
	size := copyPacketViews(buffers[0], pkt)
	sizes[0], segmentSizes[0], owners[0] = size, 0, nil
	gso := pkt.GSOOptions
	if gso.Type == stack.GSOTCPv4 || gso.Type == stack.GSOTCPv6 {
		if gso.MSS > 0 && pkt.Data().Size() > int(gso.MSS) {
			segmentSizes[0] = pkt.HeaderSize() + int(gso.MSS)
		}
		inbound := pkt.CloneToInbound()
		inbound.NetworkProtocolNumber = pkt.NetworkProtocolNumber
		inbound.RXChecksumValidated = gso.NeedsCsum
		owners[0] = inbound
	}
	return 1, nil
}

func (b *benchTun) Write(p []byte) (int, error) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	b.link.inject(ipv4.ProtocolNumber, pkt, false)
	pkt.DecRef()
	return len(p), nil
}

func (b *benchTun) WriteTCPPacket(pkt *stack.PacketBuffer) error {
	if b.ctx.Err() != nil {
		return tunnel.ErrUnavailable
	}
	inbound := pkt.CloneToInbound()
	defer inbound.DecRef()
	b.link.inject(pkt.NetworkProtocolNumber, inbound, pkt.GSOOptions.NeedsCsum)
	return nil
}

func (b *benchTun) Close() error {
	b.stop()
	b.link.Close()
	b.stack.Close()
	return nil
}

func freePort() (uint16, error) {
	t, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := uint16(t.Addr().(*net.TCPAddr).Port)
	_ = t.Close()
	u, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, err
	}
	_ = u.Close()
	return port, nil
}

func startFlood(t *benchTun, ip [4]byte) {
	ln, err := gonet.ListenTCP(t.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip), Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		panic(err)
	}
	go func() {
		payload := make([]byte, 64<<10)
		for i := range payload {
			payload[i] = byte(i)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				go func() {
					var sink [32 << 10]byte
					for {
						if _, err := c.Read(sink[:]); err != nil {
							return
						}
					}
				}()
				for {
					if _, err := c.Write(payload); err != nil {
						return
					}
				}
			}(c)
		}
	}()
}

func main() {
	dir := flag.String("dir", ".", "working directory")
	infoOut := flag.String("out", "", "json info output file")
	transportKind := flag.String("transport", "mixed", "mixed, quic, or tcp")
	flag.Parse()

	if err := os.MkdirAll(*dir, 0755); err != nil {
		panic(err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	var clientSeed [ed25519.SeedSize]byte
	clientSeed[0] = 99
	clientKey := ed25519.NewKeyFromSeed(clientSeed[:])

	state := testutil.Topology()
	state.Agents = state.Agents[:4]
	n := &state.Networks[0]
	n.CIDR = netip.MustParsePrefix("198.18.0.0/24")
	n.Nodes = n.Nodes[:4]
	for i := range n.Nodes {
		n.Nodes[i].Address = netip.MustParseAddr(fmt.Sprintf("198.18.0.%d", i+1))
	}
	n.Nodes[3].Client = true
	state.Agents[3].PublicKey = clientKey.Public().(ed25519.PublicKey)
	state.Agents[3].Endpoints = []model.Endpoint{}

	mode := strings.ToLower(strings.TrimSpace(*transportKind))
	for i := range 3 {
		var p uint16
		var err error
		for range 50 {
			p, err = freePort()
			if err == nil {
				break
			}
		}
		if err != nil {
			panic(err)
		}
		state.Agents[i].ListenPort = p
		state.Agents[i].Endpoints = []model.Endpoint{
			{ID: testutil.ID(30 + i*2), Transport: model.QUIC, Source: model.Manual, URL: fmt.Sprintf("quic://127.0.0.1:%d", p)},
			{ID: testutil.ID(31 + i*2), Transport: model.TCP, Source: model.Manual, URL: fmt.Sprintf("tcp://127.0.0.1:%d", p)},
		}
	}

	var targetAddrs []string
	switch mode {
	case "quic", "tcp":
		tr := model.Transport(mode)
		n.Edges = []model.Edge{
			{ID: testutil.ID(40), A: testutil.ID(20), B: testutil.ID(21), Weight: 20, Enabled: true, Transports: []model.Transport{tr}, Methods: model.ConnectionMethods{IPv4Direct: true}},
			{ID: testutil.ID(41), A: testutil.ID(21), B: testutil.ID(22), Weight: 20, Enabled: true, Transports: []model.Transport{tr}, Methods: model.ConnectionMethods{IPv4Direct: true}},
			{ID: testutil.ID(42), A: testutil.ID(20), B: testutil.ID(23), Weight: 1, Enabled: true, Transports: []model.Transport{tr}, Methods: model.ConnectionMethods{IPv4Direct: true}},
		}
		targetAddrs = []string{fmt.Sprintf("%s:8080", n.Nodes[0].Address.String())}
	default:
		// Mixed topology: Client D reaches Node A over QUIC and Node C over TCP concurrently.
		n.Edges = []model.Edge{
			{ID: testutil.ID(40), A: testutil.ID(20), B: testutil.ID(21), Weight: 20, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true}},
			{ID: testutil.ID(41), A: testutil.ID(21), B: testutil.ID(22), Weight: 20, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true}},
			{ID: testutil.ID(42), A: testutil.ID(20), B: testutil.ID(23), Weight: 1, Enabled: true, Transports: []model.Transport{model.QUIC}, Methods: model.ConnectionMethods{IPv4Direct: true}},
			{ID: testutil.ID(43), A: testutil.ID(23), B: testutil.ID(22), Weight: 1, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true}},
		}
		targetAddrs = []string{
			fmt.Sprintf("%s:8080", n.Nodes[0].Address.String()),
			fmt.Sprintf("%s:8080", n.Nodes[2].Address.String()),
		}
	}

	tuns := make([]*benchTun, 3)
	for i := range 3 {
		idx := i
		var seed [ed25519.SeedSize]byte
		seed[0] = byte(i + 1)
		opts := agent.DataPlaneOptions{
			BindHost: "127.0.0.1",
			TunnelFactory: func(cfg tunnel.Config) (tunnel.Device, error) {
				bt, err := newBenchTun(cfg)
				tuns[idx] = bt
				return bt, err
			},
		}
		if mode == "quic" || mode == "tcp" {
			opts.PreferredTransport = model.Transport(mode)
		}
		rt, err := agent.NewDataPlane(ctx, ed25519.NewKeyFromSeed(seed[:]), opts)
		if err != nil {
			panic(err)
		}
		defer rt.Close()
		snap, err := routing.Compile(state, state.Agents[i].ID)
		if err != nil {
			panic(err)
		}
		if err := rt.Apply(ctx, snap); err != nil {
			panic(err)
		}
	}

	startFlood(tuns[0], n.Nodes[0].Address.As4())
	startFlood(tuns[2], n.Nodes[2].Address.As4())

	db, err := store.Open(filepath.Join(*dir, "controller.db"))
	if err != nil {
		panic(err)
	}
	defer db.Close()
	cur, _ := db.Read()
	if _, err := db.Update(cur.Revision, func(s *model.State) error { *s = state; return nil }); err != nil {
		panic(err)
	}
	ctrlSrv, err := control.New(db, control.Options{Password: "synthetic-bench-pass"})
	if err != nil {
		panic(err)
	}
	defer ctrlSrv.Close()
	ca, err := pki.LoadOrCreate(db)
	if err != nil {
		panic(err)
	}
	tlsCfg, err := ca.ServerTLS([]string{"controller.graphnet.test"})
	if err != nil {
		panic(err)
	}
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	srv := controltransport.NewServer(rawLn, ctrlSrv, tlsCfg)
	go srv.Serve()
	defer func() {
		srv.Close()
		srv.Wait()
	}()

	_, portStr, _ := net.SplitHostPort(rawLn.Addr().String())
	caPath := filepath.Join(*dir, "ca.pem")
	if err := os.WriteFile(caPath, ca.PEM, 0644); err != nil {
		panic(err)
	}

	info := map[string]string{
		"server":  fmt.Sprintf("https://controller.graphnet.test:%s", portStr),
		"key":     base64.StdEncoding.EncodeToString(clientSeed[:]),
		"ca_file": caPath,
		"host_ip": "127.0.0.1",
		"targets": strings.Join(targetAddrs, ","),
		"port0":   fmt.Sprintf("%d", state.Agents[0].ListenPort),
		"port1":   fmt.Sprintf("%d", state.Agents[1].ListenPort),
		"port2":   fmt.Sprintf("%d", state.Agents[2].ListenPort),
	}
	rawInfo, _ := json.Marshal(info)
	if *infoOut != "" {
		if err := os.WriteFile(*infoOut, rawInfo, 0644); err != nil {
			panic(err)
		}
	}
	fmt.Println(string(rawInfo))
	<-ctx.Done()
}

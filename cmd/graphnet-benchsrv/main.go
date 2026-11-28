// Command graphnet-benchsrv runs a synthetic in-memory 3-node GraphNet mesh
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

type benchTun struct {
	cfg   tunnel.Config
	stack *stack.Stack
	ep    *channel.Endpoint
	ctx   context.Context
	stop  context.CancelFunc
}

func newBenchTun(cfg tunnel.Config) (*benchTun, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, uint32(cfg.MTU), "")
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
	return &benchTun{cfg: cfg, stack: s, ep: ep, ctx: ctx, stop: cancel}, nil
}

func (b *benchTun) Name() string                  { return "bench0" }
func (b *benchTun) Configuration() tunnel.Config { return b.cfg }

func (b *benchTun) Read(p []byte) (int, error) {
	pkt := b.ep.ReadContext(b.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	return view.Read(p)
}

func (b *benchTun) Write(p []byte) (int, error) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	b.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	return len(p), nil
}

func (b *benchTun) Close() error {
	b.stop()
	b.ep.Close()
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

func main() {
	dir := flag.String("dir", ".", "working directory")
	infoOut := flag.String("out", "", "json info output file")
	transportKind := flag.String("transport", "quic", "quic or tcp")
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

	tr := model.Transport(*transportKind)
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
		state.Agents[i].Endpoints = []model.Endpoint{{
			ID:        testutil.ID(30 + i),
			Transport: tr,
			Source:    model.Manual,
			URL:       fmt.Sprintf("%s://127.0.0.1:%d", tr, p),
		}}
	}
	for i := range n.Edges {
		n.Edges[i].Transports = []model.Transport{tr}
	}

	tuns := make([]*benchTun, 3)
	var runtimes []*agent.DataPlane
	for i := range 3 {
		idx := i
		var seed [ed25519.SeedSize]byte
		seed[0] = byte(i + 1)
		rt, err := agent.NewDataPlane(ctx, ed25519.NewKeyFromSeed(seed[:]), agent.DataPlaneOptions{
			BindHost:           "127.0.0.1",
			PreferredTransport: tr,
			TunnelFactory: func(cfg tunnel.Config) (tunnel.Device, error) {
				bt, err := newBenchTun(cfg)
				tuns[idx] = bt
				return bt, err
			},
		})
		if err != nil {
			panic(err)
		}
		defer rt.Close()
		runtimes = append(runtimes, rt)
		snap, err := routing.Compile(state, state.Agents[i].ID)
		if err != nil {
			panic(err)
		}
		if err := rt.Apply(ctx, snap); err != nil {
			panic(err)
		}
	}

	targetIP := n.Nodes[2].Address.As4()
	floodLn, err := gonet.ListenTCP(tuns[2].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(targetIP), Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		panic(err)
	}
	defer floodLn.Close()
	go func() {
		payload := make([]byte, 64<<10)
		for i := range payload {
			payload[i] = byte(i)
		}
		for {
			c, err := floodLn.Accept()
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
		"targets": fmt.Sprintf("%s:8080", netip.AddrFrom4(targetIP).String()),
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

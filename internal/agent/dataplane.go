package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/edge"
	"github.com/eddiexyang/graphnet/internal/eventlog"
	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/gateway"
	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/linkstate"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"github.com/eddiexyang/graphnet/internal/wire"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type DataPlaneOptions struct {
	TunnelFactory tunnel.Factory
	BindHost      string
	Logger        *slog.Logger
	Endpoints     func([]model.Endpoint) error
	// Embedded runs the data plane inside another application: it manages no
	// host gateway rules and listens on an ephemeral port instead of the
	// configured one.
	Embedded bool
	// StreamReceiveWindow is every mux stream's receive window (0 = 32 MiB,
	// or the Link's kernel receive buffer when larger).
	StreamReceiveWindow uint64
}
type runtimeState struct {
	snapshot model.Snapshot
	router   *forwarding.Router
	edges    *edge.Manager
	devices  map[model.ID]*runtimeTunnel
	tcp      map[model.ID]*runtimeTCP
	// selfAddress is this Agent's overlay address per network, for replay
	// requests of its TCP sessions.
	selfAddress map[model.ID]netip.Addr
	// tcpProxy holds the networks that carry TCP as streams.
	tcpProxy map[model.ID]bool
}

type DataPlane struct {
	totals linkRegistry
	// forwarding fires when configuration or routes change.
	forwarding changeSignal
	// networkMTU is the smallest MTU of the committed Networks, 0 for none.
	// mtuChanged fires when it changes.
	networkMTU    atomic.Int64
	mtuChanged    changeSignal
	gateway       gateway.Manager
	identity      ed25519.PrivateKey
	options       DataPlaneOptions
	ctx           context.Context
	cancel        context.CancelFunc
	applyMu       sync.Mutex
	state         atomic.Pointer[runtimeState]
	wg            sync.WaitGroup
	closed        bool
	lastRoutes    *model.RouteUpdate
	discoveryWake chan struct{}
	repairWake    chan struct{}
	linkState     *linkstate.Engine
	damper        *linkstate.EdgeDamper
	clientDamper  *linkstate.ClientDamper
	sessions      sessions
	// events are this Agent's recent events, for its reports.
	events *eventlog.Log
	// mtuDropped counts packets over their network's MTU; drops, packets
	// from peers the router refused. Each new Router counts in them.
	mtuDropped atomic.Uint64
	drops      forwarding.DropCounts
	// loop drops the packets the host routed into the GraphNet interfaces
	// that would loop; nil when embedded, which reads no host interface.
	loop *loopGuard
	// rebuildEdges makes the next configuration replace the edge manager,
	// and with it the sockets to peers.
	rebuildEdges bool
}

func NewDataPlane(parent context.Context, identity ed25519.PrivateKey, options DataPlaneOptions) (*DataPlane, error) {
	if len(identity) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid agent identity")
	}
	if options.TunnelFactory == nil {
		options.TunnelFactory = tunnel.Open
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(parent)
	runtime := &DataPlane{identity: append(ed25519.PrivateKey{}, identity...), options: options, ctx: ctx, cancel: cancel, discoveryWake: make(chan struct{}, 1), repairWake: make(chan struct{}, 1), events: eventlog.New()}
	runtime.linkState = runtime.newLinkState()
	runtime.sessions.init()
	if !options.Embedded {
		runtime.loop = newLoopGuard(runtime.events.Add)
		runtime.wg.Add(1)
		go func() {
			defer runtime.wg.Done()
			runtime.loop.run(ctx, func() []model.LinkStatus {
				if state := runtime.state.Load(); state != nil {
					return state.edges.Report()
				}
				return nil
			})
		}()
	}
	runtime.wg.Add(3)
	go runtime.rerouteLoop()
	go runtime.repairLoop()
	go func() { defer runtime.wg.Done(); runtime.linkState.Run(ctx) }()
	if options.Endpoints != nil {
		runtime.wg.Add(1)
		go runtime.discover()
	}
	return runtime, nil
}
func (r *DataPlane) Apply(ctx context.Context, snapshot model.Snapshot) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	return r.applyLocked(ctx, snapshot)
}

func (r *DataPlane) applyLocked(ctx context.Context, snapshot model.Snapshot) error {
	if r.closed {
		return errors.New("agent runtime is closed")
	}
	// From a controller, or a disk cache, from before route mode was removed:
	// such a subnet is off.
	if n := snapshot.RetireRouteGateways(); n > 0 {
		r.options.Logger.Warn("advertised subnets in gateway mode route, which this Agent no longer has, are off", "subnets", n, "revision", snapshot.Revision)
	}
	if err := snapshot.Validate(snapshot.AgentID); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := r.state.Load()
	// A lower revision is no rollback: a rebuilt controller restarts its
	// revisions, and the Reconciler applies configurations in the order the
	// controller sends them.
	if previous != nil && previous.snapshot.AgentID != snapshot.AgentID {
		return errors.New("runtime identity change")
	}
	next := &runtimeState{snapshot: snapshot.Clone(), devices: map[model.ID]*runtimeTunnel{}, tcp: map[model.ID]*runtimeTCP{}, selfAddress: map[model.ID]netip.Addr{}, tcpProxy: map[model.ID]bool{}}
	for _, network := range snapshot.Networks {
		next.selfAddress[network.ID] = network.Self.Address
	}
	prepared := []tunnel.Device{}
	var preparedTCP []*runtimeTCP
	type tunnelUpdate struct {
		network       model.ID
		device        *runtimeTunnel
		apply         func(tunnel.Config) error
		before, after tunnel.Config
	}
	var tunnelUpdates, updated []tunnelUpdate
	committed := false
	newManager := false
	gatewayChanged := false
	defer func() {
		if !committed {
			for _, tcp := range preparedTCP {
				tcp.engine.Close()
			}
			if gatewayChanged {
				if err := r.applyGateway(context.Background(), snapshot.AgentID, gatewayEntries(previous)); err != nil {
					r.options.Logger.Error("gateway rollback failed", "error", err)
				}
			}
			for i := len(updated) - 1; i >= 0; i-- {
				update := updated[i]
				if err := update.apply(update.before); err != nil {
					r.failTunnel(update.network, update.device, fmt.Errorf("rollback TUN configuration: %w", err))
				}
			}
			for _, device := range prepared {
				device.Close()
			}
			if newManager && next.edges != nil {
				next.edges.Close()
			}
		}
	}()
	for _, network := range snapshot.Networks {
		cfg := tunnel.Config{Name: tunnel.NetworkName(string(network.ID)), Address: netip.PrefixFrom(network.Self.Address, network.CIDR.Bits()), MTU: network.MTU}
		if previous != nil {
			if old := previous.devices[network.ID]; old != nil && old.failure.Load() == nil {
				before := old.Configuration()
				if before.Address == cfg.Address && before.MTU == cfg.MTU {
					next.devices[network.ID] = old
					continue
				}
				var apply func(tunnel.Config) error
				if updater, ok := old.Device.(tunnel.Reconfigurable); ok {
					apply = updater.Reconfigure
				} else if setter, ok := old.Device.(tunnel.MTUSetter); ok && before.Address == cfg.Address {
					apply = func(c tunnel.Config) error { return setter.SetMTU(c.MTU) }
				}
				if apply != nil {
					cfg.Name = before.Name
					tunnelUpdates = append(tunnelUpdates, tunnelUpdate{network.ID, old, apply, before, cfg})
					next.devices[network.ID] = old
					continue
				}
				// No change in place: a new device replaces it.
				if _, holds := old.Device.(tunnel.NameHolder); holds {
					r.retireTunnel(network.ID, old)
				}
			}
		}
		device, err := r.options.TunnelFactory(cfg)
		if err != nil {
			return fmt.Errorf("network %s: %w", network.Name, err)
		}
		prepared = append(prepared, device)
		next.devices[network.ID] = newRuntimeTunnel(device)
	}
	if previous != nil && !r.rebuildEdges && (r.options.Embedded || previous.snapshot.ListenPort == snapshot.ListenPort) {
		next.edges = previous.edges
	} else {
		var err error
		port := snapshot.ListenPort
		if r.options.Embedded {
			port = 0
		}
		next.edges, err = edge.New(r.ctx, r.identity, r.options.BindHost, port, r.receiveBatch, headers{r}, edge.Options{
			Track:        r.totals.track,
			Record:       r.recordEdgeEvent,
			StreamWindow: r.options.StreamReceiveWindow,
		})
		if err != nil {
			return fmt.Errorf("listen for peers: %w", err)
		}
		next.edges.EnableStreams(r.acceptTCP)
		next.edges.EnableLinkState(r.linkStateHandler())
		newManager = true
	}
	forwardingSnapshot := carryLiveRoutes(snapshot, r.lastRoutes)
	router, err := forwarding.New(forwardingSnapshot, next.edges.Send, r.deliver, forwarding.BatchOptions{Deliver: r.deliverBatch, SendOwned: next.edges.SendOwnedBatch})
	if err != nil {
		return err
	}
	router.SetTCPIntercept(r.interceptTCP)
	router.SetMTUDropped(&r.mtuDropped)
	router.SetDropCounts(&r.drops)
	router.SetSessionReplay(r.handleReplayRequest)
	if r.loop != nil {
		router.SetLoopGuard(r.loop)
	}
	next.router = router
	for _, network := range snapshot.Networks {
		next.tcpProxy[network.ID] = network.TCPProxy
		fingerprint := tcpFingerprint(network)
		_, offload := next.devices[network.ID].Device.(tunnel.TCPPacketWriter)
		if previous != nil && previous.tcp[network.ID] != nil && previous.tcp[network.ID].fingerprint == fingerprint && previous.tcp[network.ID].offload == offload {
			next.tcp[network.ID] = previous.tcp[network.ID]
			continue
		}
		tcp, err := r.newTCP(network.ID, fingerprint, network.MTU, offload)
		if err != nil {
			return fmt.Errorf("network %s: prepare TCP access stack: %w", network.Name, err)
		}
		next.tcp[network.ID] = tcp
		preparedTCP = append(preparedTCP, tcp)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, update := range tunnelUpdates {
		err := update.apply(update.after)
		if err == nil {
			updated = append(updated, update)
			continue
		}
		// A device a failed change may have left half changed is not used
		// again: a new one replaces it, opened after it closes, as it holds
		// its name. If that fails too, the network is in TUN recovery, which
		// reopens its device as the published configuration has it.
		r.options.Logger.Warn("TUN change in place failed; rebuilding it", "network", update.network, "error", err)
		r.retireTunnel(update.network, update.device)
		device, openErr := r.options.TunnelFactory(update.after)
		if openErr != nil {
			return fmt.Errorf("network %s: update TUN configuration: %w; rebuild TUN: %w", update.network, err, openErr)
		}
		prepared = append(prepared, device)
		next.devices[update.network] = newRuntimeTunnel(device)
	}
	if err := r.applyGateway(ctx, snapshot.AgentID, gatewayEntries(next)); err != nil {
		return fmt.Errorf("configure gateway: %w", err)
	}
	gatewayChanged = true
	// Install live routes on the new router before publishing it.
	if linkstate.Active(snapshot) {
		if update := r.linkState.Configure(snapshot); update != nil {
			start := time.Now()
			err := r.applyRoutesToStateLocked(next, *update)
			r.linkState.Applied(*update, err, time.Since(start))
		}
	}
	if newManager {
		if err := next.edges.Apply(snapshot); err != nil {
			return err
		}
		r.state.Store(next)
	} else {
		// Switch forwarding before the shared manager removes old edges.
		r.state.Store(next)
		if err := next.edges.Apply(snapshot); err != nil {
			return err
		}
	}
	r.forwarding.fire()
	for _, network := range snapshot.Networks {
		next.tcp[network.ID].engine.SetMTU(network.MTU)
		next.tcp[network.ID].engine.AbortUnadmitted(func(ip netip.Addr) bool {
			return next.router.AdmitsLocal(network.ID, ip)
		})
	}
	select {
	case r.discoveryWake <- struct{}{}:
	default:
	}
	committed = true
	if newManager {
		r.rebuildEdges = false
	}
	if r.loop != nil {
		r.loop.refreshSoon()
	}
	if previous != nil {
		r.retimeSessions(previous, next)
	}
	r.setNetworkMTU(snapshot.Networks)
	r.routesChanged()
	r.options.Logger.Info("configuration applied", "revision", snapshot.Revision, "networks", len(snapshot.Networks), "listen_port", snapshot.ListenPort)
	for id, device := range next.devices {
		if previous == nil || previous.devices[id] != device {
			r.wg.Add(1)
			go r.readTunnel(id, device)
		}
	}
	if previous != nil {
		if previous.edges != next.edges {
			previous.edges.Close()
		}
		for id, device := range previous.devices {
			if next.devices[id] != device {
				device.Close()
			}
		}
		for id, tcp := range previous.tcp {
			if next.tcp[id] != tcp {
				tcp.engine.Close()
			}
		}
	}
	return nil
}

// applyGateway leaves host rules alone when embedded; client nodes have no
// gateway subnets.
func (r *DataPlane) applyGateway(ctx context.Context, id model.ID, entries []gateway.Entry) error {
	if r.options.Embedded {
		return nil
	}
	return r.gateway.Apply(ctx, id, entries)
}

// Device returns the device the applied configuration uses for network, or
// nil. A configuration being prepared, or rolled back, never changes it.
func (r *DataPlane) Device(network model.ID) tunnel.Device {
	state := r.state.Load()
	if state == nil || state.devices[network] == nil {
		return nil
	}
	return state.devices[network].Device
}

// ErrNotConfigured is returned before the first configuration is applied.
var ErrNotConfigured = errors.New("agent runtime is not configured")

// NetworkFor returns the Network whose forwarding table can carry traffic to
// destination from this node, and this node's address in it: another node
// owns the destination and a route exists.
func (r *DataPlane) NetworkFor(destination netip.Addr) (model.ID, netip.Addr, error) {
	state := r.state.Load()
	if state == nil {
		return "", netip.Addr{}, ErrNotConfigured
	}
	var last error = forwarding.ErrDestination
	for _, n := range state.snapshot.Networks {
		_, local, err := state.router.NextHop(n.ID, destination)
		if err == nil && !local {
			return n.ID, n.Self.Address, nil
		}
		if err != nil && !errors.Is(err, forwarding.ErrDestination) {
			last = err
		}
	}
	return "", netip.Addr{}, last
}

// SendIP forwards a single raw L3 IP packet originating from this node's
// overlay address in network through the data plane router.
func (r *DataPlane) SendIP(ctx context.Context, network model.ID, raw []byte) error {
	state := r.state.Load()
	if state == nil {
		return ErrNotConfigured
	}
	return state.router.FromTunnel(ctx, network, raw)
}

// SendAccessIP forwards a packet an embedding application sends from this
// node's overlay address in network, as a packet read from a TUN device is
// forwarded: a Network with the TCP proxy carries its TCP in streams.
func (r *DataPlane) SendAccessIP(ctx context.Context, network model.ID, raw []byte) error {
	state := r.state.Load()
	if state == nil {
		return ErrNotConfigured
	}
	return r.accessPacket(state, ctx, network, raw)
}

func (r *DataPlane) Report() []model.LinkStatus {
	state := r.state.Load()
	if state == nil {
		return nil
	}
	links := state.edges.Report()
	// A Link of an edge damping holds down carries nothing routed.
	held := map[[2]model.ID]linkstate.HeldEdge{}
	for _, h := range r.heldEdges(time.Now()) {
		held[[2]model.ID{h.Network, h.Edge}] = h
	}
	for i := range links {
		if h, ok := held[[2]model.ID{links[i].NetworkID, links[i].EdgeID}]; ok && links[i].Active {
			links[i].Reason = model.LinkReason{Code: model.ReasonDamped, Detail: fmt.Sprintf("held down for %s after %d failures", time.Duration(h.RemainingMS)*time.Millisecond, h.Failures)}
		}
	}
	return links
}

// recordEdgeEvent keeps an event of a Link; one that brings a Link up or
// down changes the peers the loop guard knows.
func (r *DataPlane) recordEdgeEvent(e model.AgentEvent) {
	r.events.Add(e)
	if r.loop != nil && (e.Kind == model.EventLinkUp || e.Kind == model.EventLinkDown) {
		r.loop.refreshSoon()
	}
}

// Events returns this Agent's kept events numbered after seq.
func (r *DataPlane) Events(seq uint64) []model.AgentEvent { return r.events.Since(seq) }

// Counters reports data-plane event totals.
func (r *DataPlane) Counters() map[string]uint64 {
	state := r.state.Load()
	if state == nil {
		return nil
	}
	counters := state.edges.Counters()
	counters["mtu_dropped"] = r.mtuDropped.Load()
	var remote, local uint64
	for _, tcp := range state.tcp {
		byRemote, byLocal := tcp.engine.Refused()
		remote, local = remote+byRemote, local+byLocal
	}
	counters["tcp_access_refused_remote"] = remote
	counters["tcp_access_refused_local"] = local
	if r.loop != nil {
		r.loop.counters(counters, state.snapshot.Networks)
	}
	for k, v := range state.router.Dropped() {
		counters[k] = v
	}
	for k, v := range r.sessionCounters() {
		counters[k] = v
	}
	return counters
}
func (r *DataPlane) Close() error {
	r.applyMu.Lock()
	if r.closed {
		r.applyMu.Unlock()
		return nil
	}
	r.closed = true
	r.cancel()
	state := r.state.Swap(nil)
	var gatewayErr error
	if !r.options.Embedded {
		gatewayErr = r.gateway.Close()
	}
	if gatewayErr != nil {
		r.options.Logger.Error("gateway cleanup failed", "error", gatewayErr)
	}
	r.applyMu.Unlock()
	if state != nil {
		for _, device := range state.devices {
			device.Close()
		}
		state.edges.Close()
		for _, tcp := range state.tcp {
			tcp.engine.Close()
		}
	}
	r.wg.Wait()
	return gatewayErr
}
func (r *DataPlane) readTunnel(network model.ID, device *runtimeTunnel) {
	defer r.wg.Done()
	if batch, ok := device.Device.(tunnel.BatchDevice); ok {
		r.readTunnelBatch(network, device, batch)
		return
	}
	if owned, ok := device.Device.(tunnel.OwnedOffloadReader); ok {
		r.readTunnelPackets(network, device, 1, 65535, owned.ReadOwnedOffloadBatch)
		return
	}
	buffer := make([]byte, wire.MaxIPPacket+1)
	for {
		n, err := device.Read(buffer)
		if err == nil && n == 0 {
			err = io.ErrNoProgress
		}
		if err != nil {
			r.failTunnel(network, device, err)
			return
		}
		state := r.state.Load()
		if state == nil || state.devices[network] != device {
			continue
		}
		// Invalid, unroutable or congested packets are dropped independently; a bad
		// packet cannot terminate the interface forwarding loop.
		r.accessPacket(state, r.ctx, network, buffer[:n])
	}
}

// headers rebuilds the packet headers of IP messages against the active
// forwarding table; messages arriving before the first table is published are
// dropped.
type headers struct{ r *DataPlane }

func (h headers) Rebuild(header []byte, network [16]byte, hopLimit uint8, payload []byte) bool {
	state := h.r.state.Load()
	return state != nil && state.router.RebuildHeader(header, network, hopLimit, payload)
}
func (r *DataPlane) deliver(ctx context.Context, network model.ID, raw []byte) error {
	state := r.state.Load()
	if state == nil {
		return errors.New("agent runtime is not configured")
	}
	if crossNetwork(state, network, raw) {
		return forwarding.ErrDestination
	}
	device := state.devices[network]
	if device == nil {
		return forwarding.ErrNetwork
	}
	if device.failure.Load() != nil {
		return tunnel.ErrUnavailable
	}
	n, err := device.Write(raw)
	if errors.Is(err, tunnel.ErrUnavailable) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
		r.failTunnel(network, device, err)
	}
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}

type tunnelPacketReader func(buffers [][]byte, sizes, segmentSizes []int, owners []*stack.PacketBuffer) (int, error)

func (r *DataPlane) readTunnelBatch(network model.ID, device *runtimeTunnel, batch tunnel.BatchDevice) {
	if owned, ok := batch.(tunnel.OwnedOffloadReader); ok {
		r.readTunnelPackets(network, device, batch.BatchSize(), 65535, owned.ReadOwnedOffloadBatch)
		return
	}
	if offload, ok := batch.(tunnel.OffloadReader); ok {
		r.readTunnelPackets(network, device, batch.BatchSize(), 65535,
			func(buffers [][]byte, sizes, segmentSizes []int, _ []*stack.PacketBuffer) (int, error) {
				return offload.ReadOffloadBatch(buffers, sizes, segmentSizes)
			})
		return
	}
	r.readTunnelPackets(network, device, batch.BatchSize(), wire.MaxIPPacket+1,
		func(buffers [][]byte, sizes, _ []int, _ []*stack.PacketBuffer) (int, error) {
			return batch.ReadBatch(buffers, sizes)
		})
}

func (r *DataPlane) readTunnelPackets(network model.ID, device *runtimeTunnel, batchSize, firstBufferSize int, read tunnelPacketReader) {
	buffers := make([][]byte, batchSize)
	sizes := make([]int, batchSize)
	segmentSizes := make([]int, batchSize)
	packets := make([][]byte, batchSize)
	owners := make([]*stack.PacketBuffer, batchSize)
	releaseOwners := func() {
		for i, owner := range owners {
			if owner != nil {
				owner.DecRef()
				owners[i] = nil
			}
		}
	}
	defer releaseOwners()
	// TCP offload may return one coalesced packet. Other slots are MTU sized.
	buffers[0] = make([]byte, firstBufferSize)
	for i := 1; i < batchSize; i++ {
		buffers[i] = make([]byte, wire.MaxIPPacket+1)
	}

	for {
		n, err := read(buffers, sizes, segmentSizes, owners)
		if err == nil && n == 0 {
			err = io.ErrNoProgress
		}
		if err != nil {
			r.failTunnel(network, device, err)
			return
		}
		state := r.state.Load()
		if state == nil || state.devices[network] != device {
			releaseOwners()
			continue
		}
		for i := range n {
			packets[i] = buffers[i][:sizes[i]]
		}
		// TCP goes to the local stack when the network has the TCP proxy;
		// otherwise it is forwarded as packets. Consecutive datagrams stay
		// batched.
		start := 0
		// A read that queued more than one packet for the writers is an
		// input quantum: a datagram batch, or one TCP segmentation offload
		// packet split into its segments. Owned TCP reads return one packet
		// at a time, so the batch size alone never sees them.
		quantum := n > 1
		for i, raw := range packets[:n] {
			if !ippkt.IsTCP(raw) {
				continue
			}
			if start < i {
				state.router.FromTunnelBatch(r.ctx, network, packets[start:i])
			}
			start = i + 1
			admitted := state.router.TCPIngress(network, raw) == nil
			if segmentSizes[i] > 0 {
				admitted = state.router.TCPIngressGSO(network, raw, segmentSizes[i]) == nil
			}
			if !admitted {
				continue
			}
			if r.captureTCP(state, network, raw, true) {
				if owners[i] != nil {
					state.tcp[network].engine.InjectOwned(owners[i])
					owners[i] = nil
				} else {
					state.tcp[network].engine.Inject(raw)
				}
				continue
			}
			// Owned reads may keep the kernel's partial checksum.
			r.forwardTCP(state, network, raw, segmentSizes[i], segmentSizes[i] == 0 && owners[i] == nil)
			quantum = quantum || segmentSizes[i] > 0
		}
		if start < n {
			state.router.FromTunnelBatch(r.ctx, network, packets[start:n])
		}
		clear(packets[:n])
		releaseOwners()
		if quantum {
			// A nonblocking TUN can supply consecutive bursts indefinitely.
			// Let notified packet writers drain before another input quantum,
			// especially when the Agent has only one runnable processor. One
			// yield is not enough: every 61st schedule takes the global queue,
			// where Gosched put this goroutine, before the local writers.
			runtime.Gosched()
			runtime.Gosched()
		}
	}
}
func (r *DataPlane) receiveBatch(ctx context.Context, remote model.ID, owners []*packetbuf.Buffer) error {
	state := r.state.Load()
	if state == nil {
		packetbuf.ReleaseAll(owners)
		return errors.New("agent runtime is not configured")
	}
	return state.router.FromPeerOwnedBatch(ctx, remote, owners)
}
func (r *DataPlane) deliverBatch(ctx context.Context, network model.ID, packets [][]byte) error {
	state := r.state.Load()
	if state == nil {
		return errors.New("agent runtime is not configured")
	}
	// Packets addressed to another network never reach the TUN.
	var kept [][]byte
	for i, raw := range packets {
		if crossNetwork(state, network, raw) {
			if kept == nil {
				kept = append(make([][]byte, 0, len(packets)), packets[:i]...)
			}
		} else if kept != nil {
			kept = append(kept, raw)
		}
	}
	if kept != nil {
		if packets = kept; len(packets) == 0 {
			return nil
		}
	}
	device := state.devices[network]
	if device == nil {
		return forwarding.ErrNetwork
	}
	if device.failure.Load() != nil {
		return tunnel.ErrUnavailable
	}
	batch, ok := device.Device.(tunnel.BatchDevice)
	if !ok {
		var result error
		for _, raw := range packets {
			result = errors.Join(result, r.deliver(ctx, network, raw))
		}
		return result
	}
	err := batch.WriteBatch(packets)
	if errors.Is(err, tunnel.ErrUnavailable) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
		r.failTunnel(network, device, err)
	}
	return err
}

package carrier

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/sockets"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	// udpReceiveBuffer absorbs receive bursts while readers hand batches on.
	udpReceiveBuffer = 7 << 20
	maxPendingUDP    = 512
	udpQueueSize     = 2048
	// maxRoaming bounds the new source addresses a Datagram remembers until
	// its Link confirms one.
	maxRoaming = 8
)

// initKey names a peer's message 1 by its source and ephemeral key, so a
// retransmitted Init reaches the Datagram the first one created.
type initKey struct {
	remote netip.AddrPort
	e      [32]byte
}

// UDP carries Links over one data socket per address family, as frames that
// name their receiver by index. The same socket is used for STUN and hole
// punching; a NAT mapping must never be discovered on a different socket
// than the one carrying peer traffic.
type UDP struct {
	short        map[uint16]*Datagram
	sockets      []*net.UDPConn
	batchSockets map[*net.UDPConn]*udpBatchSocket
	mu           sync.Mutex
	writeMu      sync.Mutex
	peers        map[uint32]*Datagram
	inits        map[initKey]*Datagram
	pending      int // Datagrams whose Link has not completed its handshake.
	accept       chan *Datagram
	done         chan struct{}
	closeOnce    sync.Once
	wg           sync.WaitGroup
	stunMu       sync.Mutex
	stunPending  map[[12]byte]*stunTransaction
	// registry holds each peer and STUN server the sockets send to, while
	// they do; nil without one.
	registry *sockets.Registry
}

// Datagram is one Link's frames on the UDP socket, received under its own
// index.
type Datagram struct {
	short        uint16
	mtu          mtuCounter
	replyControl []byte
	batchSend    *udpBatchSend
	hub          *UDP
	index        uint32
	remote       netip.AddrPort // guarded by hub.mu
	roaming      map[[wire.TagSize]byte]netip.AddrPort
	roamPending  atomic.Bool
	init         *initKey
	// unhold removes remote from the hub's registry; guarded by hub.mu.
	unhold        func()
	incoming      *packetbuf.Queue
	done          chan struct{}
	closeOnce     sync.Once
	lastSeen      atomic.Int64
	authenticated atomic.Bool
}

// ListenUDP shares each address family's data socket between Links and
// STUN. The sockets use the hooks of ctx.
func ListenUDP(ctx context.Context, address string) (*UDP, error) {
	listened, err := listenUDPSockets(ctx, address)
	if err != nil {
		return nil, err
	}
	return newUDP(listened, sockets.From(ctx).Registry)
}

// hold adds the tuple of the socket that sends to remote to the registry,
// and returns what removes it.
func (h *UDP) hold(remote netip.AddrPort) func() {
	if h.registry == nil {
		return func() {}
	}
	local := h.socketFor(remote.Addr()).LocalAddr().(*net.UDPAddr)
	return h.registry.Add(sockets.Tuple{Protocol: sockets.UDP, Local: uint16(local.Port), Remote: remote})
}

func newUDP(sockets []*net.UDPConn, registry *sockets.Registry) (*UDP, error) {
	for _, socket := range sockets {
		// macOS defaults may be smaller than one permitted GraphNet message.
		if runtime.GOOS == "darwin" {
			setUDPSocketBuffers(socket)
		}
		if err := enableUDPPacketInfo(socket); err != nil {
			for _, owned := range sockets {
				owned.Close()
			}
			return nil, err
		}
	}
	hub := &UDP{sockets: sockets, registry: registry, peers: map[uint32]*Datagram{}, inits: map[initKey]*Datagram{}, accept: make(chan *Datagram, 64), done: make(chan struct{})}
	hub.batchSockets = make(map[*net.UDPConn]*udpBatchSocket, len(sockets))
	for _, socket := range sockets {
		hub.batchSockets[socket] = newUDPBatchSocket(socket)
	}
	hub.wg.Add(1 + len(sockets))
	for _, socket := range sockets {
		go hub.readLoop(socket)
	}
	go hub.expireLoop()
	return hub, nil
}

func setUDPSocketBuffers(socket *net.UDPConn) {
	for _, size := range []int{1 << 20, 512 << 10, 256 << 10, 64 << 10} {
		if socket.SetWriteBuffer(size) == nil {
			break
		}
	}
	for _, size := range []int{2 << 20, 1 << 20, 512 << 10, 256 << 10} {
		if socket.SetReadBuffer(size) == nil {
			break
		}
	}
}

func (h *UDP) LocalAddr() net.Addr { return h.sockets[0].LocalAddr() }
func (h *UDP) Close() error {
	h.stop()
	h.wg.Wait()
	return nil
}
func (h *UDP) stop() {
	h.closeOnce.Do(func() {
		close(h.done)
		for _, socket := range h.sockets {
			socket.Close()
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, peer := range h.peers {
			peer.closeOnce.Do(func() { close(peer.done); peer.incoming.Close() })
			peer.unhold()
		}
		clear(h.peers)
		clear(h.short)
		clear(h.inits)
		h.pending = 0
	})
}

// newPeerLocked registers a Datagram under a fresh random index.
func (h *UDP) newPeerLocked(remote netip.AddrPort, reply []byte) *Datagram {
	var index uint32
	for index == 0 || h.peers[index] != nil {
		var raw [4]byte
		rand.Read(raw[:])
		index = binary.BigEndian.Uint32(raw[:])
	}
	peer := &Datagram{replyControl: reply, hub: h, index: index, remote: remote, unhold: h.hold(remote), incoming: packetbuf.NewQueue(udpQueueSize), done: make(chan struct{})}
	peer.lastSeen.Store(time.Now().UnixNano())
	h.peers[index] = peer
	h.pending++
	return peer
}

// Dial starts a Link toward remote; its frames are received under the
// returned Datagram's index.
func (h *UDP) Dial(remote netip.AddrPort) (*Datagram, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if !remote.IsValid() || remote.Port() == 0 || remote.Addr().IsUnspecified() || remote.Addr().IsMulticast() {
		return nil, errors.New("invalid UDP peer address")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
		return nil, net.ErrClosed
	default:
	}
	if h.pending >= maxPendingUDP {
		return nil, errors.New("UDP pending peer limit reached")
	}
	return h.newPeerLocked(remote, nil), nil
}

// Accept returns the Datagram of the next peer's Init, which is its first
// frame.
func (h *UDP) Accept(ctx context.Context) (*Datagram, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-h.done:
			return nil, net.ErrClosed
		case peer := <-h.accept:
			select {
			case <-peer.done:
				continue
			default:
				return peer, nil
			}
		}
	}
}

type udpPacket struct {
	raw, control []byte
	remote       netip.AddrPort
	flags        int
}

func (h *UDP) readLoop(socket *net.UDPConn) {
	defer h.wg.Done()
	defer h.stop()
	reader := newUDPPacketReader(socket)
	var packets [packetbuf.BatchSize]udpPacket
	for {
		n, err := reader.readBatch(packets[:])
		if udpReadTruncated(0, err) {
			continue
		}
		if err != nil {
			return
		}
		count := 0
		for _, p := range packets[:n] {
			if udpReadTruncated(p.flags, nil) || h.receiveSTUN(p.raw, p.remote) {
				continue
			}
			packets[count] = p
			count++
		}
		h.receivePackets(socket, packets[:count])
	}
}

// receivePackets routes each frame to its Datagram and publishes each
// consecutive run for one Datagram together, preserving socket and GRO batches
// through the decryption queue. The lock also serializes acceptance and close,
// so no storage can arrive after the last close drain.
func (h *UDP) receivePackets(socket *net.UDPConn, packets []udpPacket) {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
		return
	default:
	}
	var pending [packetbuf.BatchSize]*packetbuf.Buffer
	var previous *Datagram
	count := 0
	flush := func() {
		if count > 0 {
			previous.incoming.Put(pending[:count])
			clear(pending[:count])
			count = 0
		}
	}
	defer flush()
	for _, p := range packets {
		raw := p.raw
		if len(raw) == 0 || len(raw) > wire.MaxMessage {
			continue
		}
		remote := netip.AddrPortFrom(p.remote.Addr().Unmap(), p.remote.Port())
		var peer *Datagram
		switch raw[0] {
		case wire.UDPInit:
			if peer = h.initPeerLocked(raw, remote, p); peer == nil {
				continue
			}
		case wire.UDPResp, wire.UDPData:
			index, ok := wire.UDPReceiver(raw)
			if peer = h.peers[index]; !ok || peer == nil {
				continue
			}
			if remote != peer.remote {
				if raw[0] != wire.UDPData {
					continue
				}
				peer.roamLocked(raw, remote)
			}
		default:
			i, _, header := wire.CompactDatagram(raw)
			if header == 0 {
				continue
			}
			peer = h.short[i]
			if peer == nil {
				continue
			}
			if remote != peer.remote {
				peer.roamLocked(raw, remote)
			}
		}
		if peer != previous || count == len(pending) {
			flush()
			previous = peer
		}
		frame := packetbuf.Get(len(raw))
		copy(frame.Data, raw)
		pending[count] = frame
		count++
	}
}

// initPeerLocked returns the Datagram for an Init: the one an earlier copy
// created, or a new one handed to Accept.
func (h *UDP) initPeerLocked(raw []byte, remote netip.AddrPort, p udpPacket) *Datagram {
	if len(raw) < 2+32 {
		return nil
	}
	key := initKey{remote: remote, e: [32]byte(raw[2:34])}
	if peer := h.inits[key]; peer != nil {
		return peer
	}
	if h.pending >= maxPendingUDP {
		return nil
	}
	peer := h.newPeerLocked(remote, udpReplyControl(p.control, p.remote))
	peer.init = &key
	h.inits[key] = peer
	select {
	case h.accept <- peer:
		return peer
	default:
		peer.closeLocked()
		return nil
	}
}

// Match an address change to the exact authenticated tag. Truncated
// counters can repeat or collide with a forged packet from another address.
func (d *Datagram) roamLocked(raw []byte, remote netip.AddrPort) {
	if d.roaming == nil {
		d.roaming = map[[wire.TagSize]byte]netip.AddrPort{}
	}
	if len(d.roaming) >= maxRoaming {
		clear(d.roaming)
	}
	d.roaming[[wire.TagSize]byte(raw[len(raw)-wire.TagSize:])] = remote
	d.roamPending.Store(true)
}

// Roamed is called only after authenticating a new highest counter.
func (d *Datagram) Roamed(tag [wire.TagSize]byte) {
	if !d.roamPending.Load() {
		return
	}
	d.hub.mu.Lock()
	defer d.hub.mu.Unlock()
	remote, ok := d.roaming[tag]
	if !ok {
		return
	}
	clear(d.roaming)
	d.roamPending.Store(false)
	// The batch sender is rebuilt for the new address on the next send.
	d.remote, d.replyControl, d.batchSend = remote, nil, nil
	d.unhold()
	d.unhold = d.hub.hold(remote)
}

// Index is the index the peer addresses this Datagram's frames to.
func (d *Datagram) Index() uint32 { return d.index }

func (d *Datagram) remoteAddr() netip.AddrPort {
	d.hub.mu.Lock()
	defer d.hub.mu.Unlock()
	return d.remote
}

// A session whose handshake has not completed lasts udpPendingLifetime; an
// authenticated one, udpIdleLifetime after its last authenticated packet.
const (
	udpPendingLifetime = 10 * time.Second
	udpIdleLifetime    = 2 * time.Minute
)

func (h *UDP) expireLoop() {
	defer h.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.done:
			return
		case now := <-ticker.C:
			h.expire(now)
		}
	}
}

// expire closes the sessions past their lifetime at now.
func (h *UDP) expire(now time.Time) {
	h.mu.Lock()
	expired := []*Datagram{}
	for _, peer := range h.peers {
		limit := udpPendingLifetime
		if peer.authenticated.Load() {
			limit = udpIdleLifetime
		}
		if now.Sub(time.Unix(0, peer.lastSeen.Load())) > limit {
			expired = append(expired, peer)
		}
	}
	h.mu.Unlock()
	for _, peer := range expired {
		peer.Close()
	}
}
func (d *Datagram) LocalAddr() net.Addr  { return d.hub.socketFor(d.remoteAddr().Addr()).LocalAddr() }
func (d *Datagram) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(d.remoteAddr()) }

// Authenticated is called only after validating a peer handshake. Validated
// application packets call Alive; unauthenticated traffic cannot extend lifetime.
// Established configured Links must not exhaust pending handshake admission.
func (d *Datagram) Authenticated() {
	d.hub.mu.Lock()
	if d.hub.peers[d.index] == d && !d.authenticated.Swap(true) {
		d.hub.pending--
		if d.init != nil {
			delete(d.hub.inits, *d.init)
			d.init = nil
		}
	}
	d.hub.mu.Unlock()
	d.Alive()
}
func (d *Datagram) Alive() { d.lastSeen.Store(time.Now().UnixNano()) }
func (d *Datagram) Close() error {
	d.hub.mu.Lock()
	defer d.hub.mu.Unlock()
	d.closeLocked()
	return nil
}

func (d *Datagram) closeLocked() {
	d.closeOnce.Do(func() {
		close(d.done)
		d.incoming.Close()
		d.unhold()
		if d.hub.peers[d.index] == d {
			delete(d.hub.peers, d.index)
			if d.short != 0 {
				delete(d.hub.short, d.short)
			}
			if !d.authenticated.Load() {
				d.hub.pending--
			}
		}
		if d.init != nil && d.hub.inits[*d.init] == d {
			delete(d.hub.inits, *d.init)
		}
	})
}

// Send writes one whole frame.
func (d *Datagram) Send(ctx context.Context, frame []byte) error {
	if len(frame) == 0 || len(frame) > wire.MaxMessage {
		return errors.New("invalid UDP frame size")
	}
	select {
	case <-d.done:
		return net.ErrClosed
	default:
	}
	d.hub.mu.Lock()
	remote, control := d.remote, d.replyControl
	d.hub.mu.Unlock()
	return d.noteSend(d.hub.writeDatagramControl(ctx, frame, remote, control))
}

// noteSend counts a send the kernel refused for the path's MTU.
func (d *Datagram) noteSend(err error) error {
	if err != nil && messageTooLong(err) {
		d.mtu.noteMessageSize()
	}
	return err
}

func (d *Datagram) MTUErrors() MTUErrors { return d.mtu.errors() }

func (h *UDP) writeDatagram(ctx context.Context, raw []byte, remote netip.AddrPort) error {
	return h.writeDatagramControl(ctx, raw, remote, nil)
}

func (h *UDP) writeDatagramControl(ctx context.Context, raw []byte, remote netip.AddrPort, control []byte) error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	socket := h.socketFor(remote.Addr())
	cleanup, err := deadline(ctx, socket.SetWriteDeadline)
	if err != nil {
		return err
	}
	defer cleanup()
	n, _, err := socket.WriteMsgUDPAddrPort(raw, control, remote)
	if err != nil {
		return ctxError(ctx, err)
	}
	if n != len(raw) {
		return errors.New("partial UDP datagram")
	}
	return nil
}
func (d *Datagram) receiveOwned(ctx context.Context) (*packetbuf.Buffer, error) {
	var out [1]*packetbuf.Buffer
	_, err := d.incoming.Read(ctx, out[:])
	return out[0], err
}
func (d *Datagram) Receive(ctx context.Context) ([]byte, error) {
	b, err := d.receiveOwned(ctx)
	if err != nil {
		return nil, err
	}
	defer b.Release()
	return append([]byte(nil), b.Data...), nil
}
func (d *Datagram) ReceiveBatch(ctx context.Context) ([][]byte, error) {
	batch, err := d.ReceiveOwnedBatch(ctx)
	if err != nil {
		return nil, err
	}
	defer packetbuf.ReleaseAll(batch)
	out := make([][]byte, len(batch))
	for i, b := range batch {
		out[i] = append([]byte(nil), b.Data...)
	}
	return out, nil
}
func (d *Datagram) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	out := make([]*packetbuf.Buffer, packetbuf.BatchSize)
	n, err := d.incoming.Read(ctx, out)
	return out[:n], err
}

func (d *Datagram) Unreliable() bool { return true }

// A single externally supplied socket may support both families. With separate
// wildcard sockets, select the family before sending native or STUN data.
func (h *UDP) socketFor(remote netip.Addr) *net.UDPConn {
	for _, socket := range h.sockets {
		if socket.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().Is4() == remote.Unmap().Is4() {
			return socket
		}
	}
	return h.sockets[0]
}

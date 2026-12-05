package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	quic "github.com/eddiexyang/graphnet/internal/quic"
	"github.com/eddiexyang/graphnet/internal/quic/bbr"
	"github.com/eddiexyang/graphnet/internal/quic/congestion"
	"github.com/eddiexyang/graphnet/internal/quic/monotime"
	"github.com/eddiexyang/graphnet/internal/sockets"
	"github.com/eddiexyang/graphnet/internal/wire"
	"golang.org/x/net/ipv4"
)

const (
	// QUICOverhead is what a QUIC packet adds to the IP packet of its
	// DATAGRAM frame: the first byte, an 8-byte connection ID, a packet
	// number of up to 4 bytes, the frame type, the AEAD tag and the Link
	// message's kind and hop limit. A Link on a network of MTU M sends
	// packets of M+QUICOverhead bytes.
	QUICOverhead = 1 + quicIDLength + 4 + 1 + 16 + 2

	quicIDLength = 8
	// quicQueue bounds the datagrams waiting for QUIC's reader.
	quicQueue = 1024
	// quicReceived bounds the Link messages waiting for the Link's reader.
	quicReceived = 256
	// quicPending bounds the handshakes in progress and the connections
	// waiting for their first stream.
	quicPending = 512
	// quicLengthSize is the length before each message on stream 0.
	quicLengthSize = 2
)

// QUICAuthorize maps a handshake's initiator to its Ed25519 identity, or
// rejects an unknown initiator or a key exchange no network it shares allows.
type QUICAuthorize func(noise.Initiation) (ed25519.PublicKey, error)

// QUICConfig is what a QUIC hub accepts connections with.
type QUICConfig struct {
	Identity ed25519.PrivateKey
	// ResetKey keys stateless resets. Kept across restarts, it lets this
	// side end a peer's connection it lost.
	ResetKey  [32]byte
	Authorize QUICAuthorize
	Replay    *noise.ReplayFilter
	Options   QUICOptions
	// Refused learns of a handshake refused after message 1 opened: by
	// Authorize, or as a replay. It must not block.
	Refused func(error)
}

// QUICDial is what the dialer knows before the handshake.
type QUICDial struct {
	Peer  ed25519.PublicKey
	Suite noise.Suite
	KEX   noise.KEX
	// MTU is the network's; packets are MTU+QUICOverhead bytes.
	MTU int
}

// SetQUICMTU makes QUIC's buffers hold the packets of a network of MTU mtu.
// They only grow.
func SetQUICMTU(mtu int) { quic.SetMaxPacketSize(mtu + QUICOverhead) }

// QUIC is one Link on a QUIC connection whose handshake was Noise. Link
// messages travel on stream 0 as [length 2][message], IP and DATA messages
// in DATAGRAM frames; other streams carry per-hop byte streams.
type QUIC struct {
	conn   *quic.Conn
	stream *quic.Stream
	keys   noise.Result
	peer   ed25519.PublicKey
	// initiator is a dialer's handshake, which fills keys once complete;
	// early is set while it may send 0-RTT datagrams before that.
	initiator *quicInitiator
	early     bool
	sendMu    sync.Mutex
	sendBuf   []byte
	received  chan *packetbuf.Buffer
	done      chan struct{}
	errOnce   sync.Once
	err       error
	wg        sync.WaitGroup
	mtu       mtuCounter
	// hub is the dialer's; migrated are the transports of the sockets the
	// connection migrated to, which close with it.
	hub       *QUICHub
	migrateMu sync.Mutex
	migrated  []*quic.Transport
}

func newQUIC(conn *quic.Conn, stream *quic.Stream, keys noise.Result, peer ed25519.PublicKey) *QUIC {
	stream.SetPriority(0, false)
	q := &QUIC{conn: conn, stream: stream, keys: keys, peer: peer, received: make(chan *packetbuf.Buffer, quicReceived), done: make(chan struct{})}
	q.wg.Add(2)
	go q.readStream()
	go q.readDatagrams()
	return q
}

func (q *QUIC) MTUErrors() MTUErrors { return q.mtu.errors() }

// Keys are the handshake's result: the Link ID and suite. A dialer that
// sends 0-RTT data has them once AwaitHandshake returns.
func (q *QUIC) Keys() noise.Result { return q.keys }

// Early reports a dialed connection that sends datagrams before its
// handshake completes: IP and DATA messages sent now go in 0-RTT packets,
// keyed without forward secrecy and replayable within the handshake's replay
// window, as the design allows for x25519 alone.
func (q *QUIC) Early() bool { return q.early }

// Closed reports a connection that ended.
func (q *QUIC) Closed() bool { return q.conn.Context().Err() != nil }

// AwaitHandshake waits until the handshake completes, then fills Keys.
func (q *QUIC) AwaitHandshake(ctx context.Context) error {
	select {
	case <-q.conn.HandshakeComplete():
	case <-q.conn.Context().Done():
		return context.Cause(q.conn.Context())
	case <-ctx.Done():
		return ctx.Err()
	}
	if q.initiator != nil {
		q.keys = q.initiator.keys
		q.hub.remember(q.peer, q.keys.PeerParameters)
	}
	return nil
}

// Peer is the authenticated identity of the other side.
func (q *QUIC) Peer() ed25519.PublicKey { return q.peer }

func (q *QUIC) LocalAddr() net.Addr  { return q.conn.LocalAddr() }
func (q *QUIC) RemoteAddr() net.Addr { return q.conn.RemoteAddr() }

func (q *QUIC) fail(err error) {
	q.errOnce.Do(func() {
		q.err = err
		close(q.done)
	})
}

func (q *QUIC) Close() error {
	q.fail(net.ErrClosed)
	q.stream.CancelRead(0)
	q.stream.Close()
	err := q.conn.CloseWithError(0, "")
	q.wg.Wait()
	q.migrateMu.Lock()
	for _, engine := range q.migrated {
		closeMigrated(engine)
	}
	q.migrated = nil
	q.migrateMu.Unlock()
	for {
		select {
		case b := <-q.received:
			b.Release()
		default:
			return err
		}
	}
}

func (q *QUIC) deliver(b *packetbuf.Buffer) bool {
	select {
	case q.received <- b:
		return true
	case <-q.done:
		b.Release()
		return false
	}
}

func (q *QUIC) readStream() {
	defer q.wg.Done()
	r := bufio.NewReaderSize(q.stream, 64<<10)
	var length [quicLengthSize]byte
	for {
		if _, err := io.ReadFull(r, length[:]); err != nil {
			q.fail(err)
			return
		}
		size := int(binary.BigEndian.Uint16(length[:]))
		if size == 0 || size > wire.MaxPlaintext {
			q.fail(errors.New("invalid QUIC Link message length"))
			q.conn.CloseWithError(1, "")
			return
		}
		b := packetbuf.Get(size)
		if _, err := io.ReadFull(r, b.Data); err != nil {
			b.Release()
			q.fail(err)
			return
		}
		if !q.deliver(b) {
			return
		}
	}
}

func (q *QUIC) readDatagrams() {
	defer q.wg.Done()
	for {
		raw, err := q.conn.ReceiveDatagram(q.conn.Context())
		if err != nil {
			q.fail(err)
			return
		}
		if len(raw) == 0 || !datagramKind(raw[0]) {
			continue
		}
		b := packetbuf.Get(len(raw))
		copy(b.Data, raw)
		if !q.deliver(b) {
			return
		}
	}
}

// datagramKind reports the Link messages that travel in DATAGRAM frames.
func datagramKind(kind byte) bool { return kind == wire.MsgIP || kind == wire.MsgData }

// ReceiveOwnedBatch returns the Link messages that arrived, at least one.
func (q *QUIC) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	var first *packetbuf.Buffer
	select {
	case first = <-q.received:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-q.done:
		select {
		case first = <-q.received:
		default:
			return nil, q.err
		}
	}
	out := []*packetbuf.Buffer{first}
	for len(out) < packetbuf.BatchSize {
		select {
		case b := <-q.received:
			out = append(out, b)
		default:
			return out, nil
		}
	}
	return out, nil
}

func (q *QUIC) Send(ctx context.Context, message []byte) error {
	return q.SendBatch(ctx, [][]byte{message})
}

// SendBatch sends IP and DATA messages as datagrams, dropping one too large
// for a packet, and the others on stream 0 in one write.
func (q *QUIC) SendBatch(ctx context.Context, messages [][]byte) error {
	streamed := 0
	for _, m := range messages {
		if len(m) == 0 || len(m) > wire.MaxPlaintext {
			return errors.New("invalid QUIC Link message size")
		}
		if datagramKind(m[0]) {
			if err := q.conn.SendDatagram(m); err != nil {
				if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); !tooLarge {
					return err
				}
				q.mtu.noteDatagramTooLarge()
			}
			continue
		}
		streamed += quicLengthSize + len(m)
	}
	if streamed == 0 {
		return nil
	}
	q.sendMu.Lock()
	defer q.sendMu.Unlock()
	if cap(q.sendBuf) < streamed {
		q.sendBuf = make([]byte, 0, streamed)
	}
	out := q.sendBuf[:0]
	for _, m := range messages {
		if !datagramKind(m[0]) {
			out = binary.BigEndian.AppendUint16(out, uint16(len(m)))
			out = append(out, m...)
		}
	}
	finish, err := deadline(ctx, q.stream.SetWriteDeadline)
	if err != nil {
		return err
	}
	defer finish()
	return ctxError(ctx, writeFull(q.stream, out))
}

// OpenSubstream opens a stream for per-hop bytes with the given RFC 9218
// urgency and incremental scheduling.
func (q *QUIC) OpenSubstream(ctx context.Context, urgency int8, incremental bool) (*QUICSubstream, error) {
	st, err := q.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	st.SetPriority(urgency, incremental)
	return &QUICSubstream{Stream: st}, nil
}

// AcceptSubstream accepts the next stream the peer opened after stream 0.
func (q *QUIC) AcceptSubstream(ctx context.Context) (*QUICSubstream, error) {
	st, err := q.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &QUICSubstream{Stream: st}, nil
}

// QUICSubstream is a stream beside stream 0. Closing or cancelling it
// affects only this stream.
type QUICSubstream struct {
	*quic.Stream
}

func (s *QUICSubstream) StreamID() uint64 { return uint64(s.Stream.StreamID()) }

func (s *QUICSubstream) CloseWrite() error { return s.Stream.Close() }

func (s *QUICSubstream) Cancel(code uint64) {
	s.Stream.CancelRead(quic.StreamErrorCode(code))
	s.Stream.CancelWrite(quic.StreamErrorCode(code))
}

func (s *QUICSubstream) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

// StreamErrorCode extracts the peer's QUIC stream reset or stop code.
func StreamErrorCode(err error) (uint64, bool) {
	if se, ok := errors.AsType[*quic.StreamError](err); ok {
		return uint64(se.ErrorCode), true
	}
	return 0, false
}

// quicResponder is a server's side of the handshake, in Initial CRYPTO
// frames: the client's suite and message 1, then message 2.
type quicResponder struct {
	cfg  *QUICConfig
	keys noise.Result
	peer ed25519.PublicKey
}

func (*quicResponder) ClientMessage([]byte) ([]byte, *quic.NoiseEarly, error) {
	return nil, nil, errors.New("a server sends no client message")
}

func (*quicResponder) ReadServerMessage([]byte) (quic.NoiseKeys, []byte, bool, error) {
	return quic.NoiseKeys{}, nil, false, errors.New("a server reads no server message")
}

// Respond waits for more data while message 1 does not open, as when it
// arrived in part, up to its largest size. A message 1 that opened but is
// refused ends the handshake, silently.
func (r *quicResponder) Respond(data, params []byte) ([]byte, quic.NoiseKeys, []byte, bool, error) {
	if len(data) < 2 {
		return nil, quic.NoiseKeys{}, nil, false, nil
	}
	var peer ed25519.PublicKey
	refused := false
	msg2, keys, err := noise.Respond(r.cfg.Identity, noise.Suite(data[0]), noise.QUIC, data[1:], r.cfg.Replay, func(in noise.Initiation) (noise.Response, error) {
		var err error
		if peer, err = r.cfg.Authorize(in); err != nil {
			refused = true
			return noise.Response{}, err
		}
		return noise.Response{Parameters: params}, nil
	})
	if err != nil {
		if refused || errors.Is(err, noise.ErrHandshakeReplay) {
			if r.cfg.Refused != nil {
				r.cfg.Refused(err)
			}
			return nil, quic.NoiseKeys{}, nil, false, err
		}
		if len(data) <= 1+noise.MaxMessage1 {
			return nil, quic.NoiseKeys{}, nil, false, nil
		}
		return nil, quic.NoiseKeys{}, nil, false, err
	}
	r.keys, r.peer = keys, peer
	return msg2, quic.NoiseKeys{Suite: uint8(keys.Suite), Client: keys.Receive, Server: keys.Send, Early: keys.ZeroRTT}, keys.PeerParameters, true, nil
}

// quicInitiator is a client's side of the handshake. serverParams are the
// transport parameters the server stated last time, if remembered.
type quicInitiator struct {
	cfg          noise.InitiatorConfig
	serverParams []byte
	initiator    *noise.Initiator
	keys         noise.Result
}

// ClientMessage offers 0-RTT when the exchange is x25519 and the server's
// parameters are remembered.
func (i *quicInitiator) ClientMessage(params []byte) ([]byte, *quic.NoiseEarly, error) {
	i.cfg.Parameters = params
	var err error
	if i.initiator, err = noise.NewInitiator(i.cfg); err != nil {
		return nil, nil, err
	}
	msg1, err := i.initiator.Message1()
	if err != nil {
		return nil, nil, err
	}
	var early *quic.NoiseEarly
	if secret := i.initiator.ZeroRTT(); secret != nil && i.serverParams != nil {
		early = &quic.NoiseEarly{Suite: uint8(i.cfg.Suite), Secret: secret, ServerParams: i.serverParams}
	}
	return append([]byte{byte(i.cfg.Suite)}, msg1...), early, nil
}

// ReadServerMessage waits for more data while message 2 does not open, up
// to its largest size.
func (i *quicInitiator) ReadServerMessage(data []byte) (quic.NoiseKeys, []byte, bool, error) {
	keys, err := i.initiator.ReadMessage2(data)
	if err != nil {
		if len(data) <= noise.MaxMessage2 {
			return quic.NoiseKeys{}, nil, false, nil
		}
		return quic.NoiseKeys{}, nil, false, err
	}
	i.keys = keys
	return quic.NoiseKeys{Suite: uint8(keys.Suite), Client: keys.Send, Server: keys.Receive}, keys.PeerParameters, true, nil
}

func (*quicInitiator) Respond([]byte, []byte) ([]byte, quic.NoiseKeys, []byte, bool, error) {
	return nil, quic.NoiseKeys{}, nil, false, errors.New("a client responds to no one")
}

// QUICHub dials and accepts QUIC Links on a UDP hub's sockets.
type QUICHub struct {
	udp *UDP
	cfg QUICConfig
	// servers holds each server's transport parameters from its last
	// handshake, by identity, for 0-RTT.
	serversMu sync.Mutex
	servers   map[string][]byte
	engines   map[*net.UDPConn]*quic.Transport
	sockets   map[*net.UDPConn]*quicSocket
	listeners []*quic.Listener
	slots     chan struct{}
	accepted  chan *QUIC
	wg        sync.WaitGroup
	cancel    context.CancelFunc
}

// EnableQUIC starts QUIC on the hub's sockets: datagrams whose first byte
// has bit 0x40 set go to it.
func (h *UDP) EnableQUIC(cfg QUICConfig) (*QUICHub, error) {
	cfg.Options = cfg.Options.normalize()
	resetKey := quic.StatelessResetKey(cfg.ResetKey)
	ctx, cancel := context.WithCancel(context.Background())
	q := &QUICHub{udp: h, cfg: cfg, engines: map[*net.UDPConn]*quic.Transport{}, sockets: map[*net.UDPConn]*quicSocket{}, slots: make(chan struct{}, quicPending), accepted: make(chan *QUIC), cancel: cancel}
	serverConfig := q.config()
	serverConfig.Allow0RTT = true
	serverConfig.NewHandshake = func() quic.NoiseHandshake { return &quicResponder{cfg: &q.cfg} }
	for _, socket := range h.sockets {
		setUDPSocketBuffers(socket)
		conn := &quicSocket{socket: socket, hub: h, incoming: make(chan udpPacketCopy, quicQueue), done: make(chan struct{})}
		engine := &quic.Transport{
			Conn:                             conn,
			ConnectionIDLength:               quicIDLength,
			StatelessResetKey:                &resetKey,
			DisableVersionNegotiationPackets: true,
			AllowFragmentation:               true,
			ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
				release, err := q.reserve()
				if err != nil {
					return nil, err
				}
				context.AfterFunc(ctx, release)
				return context.WithValue(ctx, quicAdmissionKey{}, release), nil
			},
		}
		listener, err := engine.Listen(unusedTLS, serverConfig)
		if err != nil {
			cancel()
			q.close()
			return nil, err
		}
		// quic-go raises SO_SNDBUF during Listen; the bounded write buffer
		// keeps send queueing tight.
		setUDPSocketBuffers(socket)
		q.engines[socket], q.sockets[socket] = engine, conn
		q.listeners = append(q.listeners, listener)
	}
	h.mu.Lock()
	h.quic = q
	h.mu.Unlock()
	for _, listener := range q.listeners {
		q.wg.Add(1)
		go func() {
			defer q.wg.Done()
			for {
				conn, err := listener.Accept(ctx)
				if err != nil {
					return
				}
				q.wg.Add(1)
				go func() {
					defer q.wg.Done()
					q.acceptConn(ctx, conn)
				}()
			}
		}()
	}
	return q, nil
}

type quicAdmissionKey struct{}

// unusedTLS is the TLS configuration QUIC requires and, under Noise, ignores.
var unusedTLS = &tls.Config{}

// acceptConn hands on a connection once the client opened stream 0.
func (q *QUICHub) acceptConn(ctx context.Context, conn *quic.Conn) {
	installBBR(conn)
	responder, _ := conn.NoiseHandshake().(*quicResponder)
	accept, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stream, err := conn.AcceptStream(accept)
	if err != nil || responder == nil || stream.StreamID() != 0 {
		conn.CloseWithError(1, "")
		return
	}
	if release, ok := conn.Context().Value(quicAdmissionKey{}).(func()); ok {
		release()
	}
	link := newQUIC(conn, stream, responder.keys, responder.peer)
	select {
	case q.accepted <- link:
	case <-ctx.Done():
		link.Close()
	}
}

// bbrPriorInFlight adapts quic-go's sentPacketHandler, which counts a packet
// in flight before OnPacketSent, to BBR's priorInFlight, 0 when leaving
// quiescence.
type bbrPriorInFlight struct {
	congestion.CongestionControlEx
}

func (w bbrPriorInFlight) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	priorInFlight := bytesInFlight
	if isRetransmittable && priorInFlight >= bytes {
		priorInFlight -= bytes
	}
	w.CongestionControlEx.OnPacketSent(sentTime, priorInFlight, packetNumber, bytes, isRetransmittable)
}

// installBBR makes BBR the congestion control of conn and of every path it
// migrates to.
func installBBR(conn *quic.Conn) {
	conn.SetCongestionControlFactory(func() congestion.CongestionControl {
		return bbrPriorInFlight{CongestionControlEx: bbr.NewBbrSender(bbr.DefaultClock{}, congestion.InitialPacketSize, bbr.ProfileStandard)}
	})
}

func (q *QUICHub) config() *quic.Config {
	opts := q.cfg.Options
	maxStreams := int64(4096)
	if opts.StreamReceiveBudget != nil && opts.MaxConnectionReceiveWindow <= DefaultQUICMaxConnectionWindow {
		maxStreams = 384
	}
	var reservedConn uint64
	if opts.StreamReceiveBudget == nil && opts.MaxConnectionReceiveWindow >= 4<<20 {
		reservedConn = opts.MaxConnectionReceiveWindow / 4
	}
	return &quic.Config{
		Versions:             []quic.Version{quic.VersionGraphNet},
		HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 15 * time.Second, KeepAlivePeriod: 5 * time.Second,
		MaxIncomingStreams: maxStreams, MaxIncomingUniStreams: -1,
		InitialStreamReceiveWindow:      opts.InitialStreamReceiveWindow,
		MaxStreamReceiveWindow:          opts.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow:  opts.InitialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:      opts.MaxConnectionReceiveWindow,
		StreamReceiveWindowBudget:       opts.StreamReceiveBudget,
		ReservedConnectionReceiveWindow: reservedConn,
		EnableDatagrams:                 true,
		DisablePathMTUDiscovery:         true,
	}
}

// reserve takes a slot for a connection until its first stream; it
// releases once.
func (q *QUICHub) reserve() (func(), error) {
	select {
	case <-q.udp.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case q.slots <- struct{}{}:
		return sync.OnceFunc(func() { <-q.slots }), nil
	default:
		return nil, errors.New("QUIC pending connection limit reached")
	}
}

// close stops QUIC; the hub's Close calls it.
func (q *QUICHub) close() {
	q.cancel()
	for _, socket := range q.sockets {
		socket.Close()
	}
	for _, engine := range q.engines {
		engine.Close()
	}
	q.wg.Wait()
}

func (q *QUICHub) Accept(ctx context.Context) (*QUIC, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-q.udp.done:
		return nil, net.ErrClosed
	case link := <-q.accepted:
		return link, nil
	}
}

// DialAt runs the handshake toward the endpoint u, at target when it is
// valid, and opens stream 0.
func (q *QUICHub) DialAt(ctx context.Context, u *url.URL, family int, target netip.Addr, d QUICDial) (*QUIC, error) {
	if u.Scheme != "quic" || family != 4 && family != 6 {
		return nil, errors.New("invalid QUIC candidate")
	}
	if !target.IsValid() {
		target, _ = netip.ParseAddr(u.Hostname())
	}
	if _, err := DialAddress(u, family, target); err != nil {
		return nil, err
	}
	addresses := []netip.Addr{target}
	var err error
	if !target.IsValid() {
		addresses, err = sockets.LookupNetIP(ctx, "ip"+strconv.Itoa(family), u.Hostname())
		if err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("endpoint has no address for permitted family")
	}
	SetQUICMTU(d.MTU)
	port, _ := strconv.ParseUint(u.Port(), 10, 16)
	for i, address := range addresses {
		attempt := ctx
		cancel := func() {}
		if deadline, ok := ctx.Deadline(); ok {
			attempt, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		}
		var link *QUIC
		link, err = q.dial(attempt, netip.AddrPortFrom(address, uint16(port)), d)
		cancel()
		if err == nil {
			return link, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, err
}

func (q *QUICHub) dial(ctx context.Context, remote netip.AddrPort, d QUICDial) (*QUIC, error) {
	initiator := &quicInitiator{cfg: noise.InitiatorConfig{Identity: q.cfg.Identity, Peer: d.Peer, Suite: d.Suite, KEX: d.KEX, Carrier: noise.QUIC}}
	early := d.KEX == noise.X25519
	if early {
		initiator.serverParams = q.remembered(d.Peer)
		early = initiator.serverParams != nil
	}
	config := q.config()
	config.InitialPacketSize = uint16(d.MTU + QUICOverhead)
	config.NewHandshake = func() quic.NoiseHandshake { return initiator }
	engine := q.engines[q.udp.socketFor(remote.Addr())]
	dial := engine.Dial
	if early {
		// The connection comes back before its handshake completes.
		dial = engine.DialEarly
	}
	conn, err := dial(ctx, net.UDPAddrFromAddrPort(remote), unusedTLS, config)
	if err != nil {
		return nil, err
	}
	installBBR(conn)
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.CloseWithError(1, "")
		return nil, err
	}
	link := newQUIC(conn, stream, initiator.keys, d.Peer)
	link.hub, link.initiator, link.early = q, initiator, early
	if !early {
		q.remember(d.Peer, initiator.keys.PeerParameters)
	}
	return link, nil
}

// remember keeps a server's transport parameters for its next 0-RTT.
func (q *QUICHub) remember(peer ed25519.PublicKey, params []byte) {
	q.serversMu.Lock()
	defer q.serversMu.Unlock()
	if q.servers == nil {
		q.servers = map[string][]byte{}
	}
	q.servers[string(peer)] = bytes.Clone(params)
}

func (q *QUICHub) remembered(peer ed25519.PublicKey) []byte {
	q.serversMu.Lock()
	defer q.serversMu.Unlock()
	return q.servers[string(peer)]
}

// Migrate moves a dialed connection to a fresh socket, as when the device
// changed networks: it validates the new path, then sends on it.
func (q *QUIC) Migrate(ctx context.Context) error {
	if q.hub == nil {
		return errors.New("only the dialer migrates a QUIC connection")
	}
	q.migrateMu.Lock()
	defer q.migrateMu.Unlock()
	network := "udp4"
	if remote, ok := q.conn.RemoteAddr().(*net.UDPAddr); ok && remote.AddrPort().Addr().Unmap().Is6() {
		network = "udp6"
	}
	listen := net.ListenConfig{Control: sockets.Control(sockets.With(ctx, q.hub.udp.hooks), nil)}
	packet, err := listen.ListenPacket(ctx, network, ":0")
	if err != nil {
		return err
	}
	resetKey := quic.StatelessResetKey(q.hub.cfg.ResetKey)
	engine := &quic.Transport{Conn: packet, ConnectionIDLength: quicIDLength, StatelessResetKey: &resetKey, DisableVersionNegotiationPackets: true, AllowFragmentation: true}
	path, err := q.conn.AddPath(engine)
	if err == nil {
		if err = path.Probe(ctx); err == nil {
			err = path.Switch()
		}
		if err != nil {
			path.Close()
		}
	}
	if err != nil {
		closeMigrated(engine)
		return err
	}
	q.migrated = append(q.migrated, engine)
	return nil
}

// closeMigrated closes a transport Migrate made, and its socket.
func closeMigrated(engine *quic.Transport) {
	engine.Close()
	engine.Conn.Close()
}

// udpPacketCopy is a datagram the hub passed to QUIC.
type udpPacketCopy struct {
	buffer *packetbuf.Buffer
	remote netip.AddrPort
}

// quicSocket is QUIC's view of a hub socket: it reads what the hub passes
// and writes to the socket directly.
type quicSocket struct {
	socket   *net.UDPConn
	hub      *UDP
	incoming chan udpPacketCopy
	done     chan struct{}
	once     sync.Once
	deadline sync.Mutex
	timer    *time.Timer
	expired  chan struct{}
	// changed is closed and replaced when the read deadline changes, so a
	// blocked read takes the new one.
	changed    chan struct{}
	lastRemote netip.AddrPort
	lastAddr   *net.UDPAddr
}

func (s *quicSocket) udpAddr(remote netip.AddrPort) *net.UDPAddr {
	if s.lastAddr != nil && s.lastRemote == remote {
		return s.lastAddr
	}
	addr := net.UDPAddrFromAddrPort(remote)
	s.lastRemote = remote
	s.lastAddr = addr
	return addr
}

// pass hands a datagram to QUIC, dropping it when QUIC's queue is full.
func (s *quicSocket) pass(raw []byte, remote netip.AddrPort) {
	buffer := packetbuf.Get(len(raw))
	copy(buffer.Data, raw)
	select {
	case s.incoming <- udpPacketCopy{buffer, remote}:
	default:
		buffer.Release()
	}
}

func (s *quicSocket) ReadFrom(raw []byte) (int, net.Addr, error) {
	for {
		s.deadline.Lock()
		if s.changed == nil {
			s.changed = make(chan struct{})
		}
		expired, changed := s.expired, s.changed
		s.deadline.Unlock()
		select {
		case p := <-s.incoming:
			n := copy(raw, p.buffer.Data)
			p.buffer.Release()
			return n, s.udpAddr(p.remote), nil
		case <-s.done:
			return 0, nil, net.ErrClosed
		case <-expired:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
		}
	}
}

func (s *quicSocket) WriteTo(raw []byte, remote net.Addr) (int, error) {
	address, ok := remote.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("invalid QUIC address")
	}
	s.hub.writeMu.Lock()
	n, err := s.socket.WriteToUDPAddrPort(raw, address.AddrPort())
	s.hub.writeMu.Unlock()
	return n, err
}

func (s *quicSocket) SyscallConn() (syscall.RawConn, error) {
	return s.socket.SyscallConn()
}

func (s *quicSocket) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	n, addr, err := s.ReadFrom(b)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	return n, 0, 0, addr.(*net.UDPAddr), nil
}

func (s *quicSocket) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	for {
		s.deadline.Lock()
		if s.changed == nil {
			s.changed = make(chan struct{})
		}
		expired, changed := s.expired, s.changed
		s.deadline.Unlock()
		select {
		case p := <-s.incoming:
			ms[0].N = copy(ms[0].Buffers[0], p.buffer.Data)
			ms[0].NN = 0
			ms[0].Flags = 0
			ms[0].Addr = s.udpAddr(p.remote)
			p.buffer.Release()
			count := 1
			for count < len(ms) {
				select {
				case p = <-s.incoming:
					ms[count].N = copy(ms[count].Buffers[0], p.buffer.Data)
					ms[count].NN = 0
					ms[count].Flags = 0
					ms[count].Addr = s.udpAddr(p.remote)
					p.buffer.Release()
					count++
				default:
					return count, nil
				}
			}
			return count, nil
		case <-s.done:
			return 0, net.ErrClosed
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		case <-changed:
		}
	}
}

func (s *quicSocket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if addr == nil {
		return 0, 0, errors.New("invalid QUIC address")
	}
	s.hub.writeMu.Lock()
	n, oobn, err := s.socket.WriteMsgUDPAddrPort(b, oob, addr.AddrPort())
	s.hub.writeMu.Unlock()
	return n, oobn, err
}

func (s *quicSocket) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}
func (s *quicSocket) LocalAddr() net.Addr              { return s.socket.LocalAddr() }
func (s *quicSocket) SetDeadline(t time.Time) error    { return s.SetReadDeadline(t) }
func (s *quicSocket) SetWriteDeadline(time.Time) error { return nil }
func (s *quicSocket) SetReadBuffer(int) error          { return nil }
func (s *quicSocket) SetWriteBuffer(int) error         { return nil }
func (s *quicSocket) SetReadDeadline(t time.Time) error {
	s.deadline.Lock()
	defer s.deadline.Unlock()
	if s.timer != nil {
		s.timer.Stop()
	}
	s.expired = nil
	if !t.IsZero() {
		expired := make(chan struct{})
		s.expired = expired
		s.timer = time.AfterFunc(time.Until(t), func() { close(expired) })
	}
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
	return nil
}

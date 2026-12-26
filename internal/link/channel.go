package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	handshakeTimeout   = 10 * time.Second
	retransmitInterval = 250 * time.Millisecond
	// maxLinkAge is when a Link's keys must be replaced by a fresh handshake.
	maxLinkAge = time.Hour
	maxBatch   = 128
)

// framing is how a carrier lays out a Link's frames.
type framing uint8

const (
	udpFraming    framing = iota // [type][receiver][counter low] + sealed
	streamFraming                // [index][length] + sealed
	wsFraming                    // [index] + sealed
)

func (f framing) header() int {
	return [...]int{wire.UDPDataHeaderSize, wire.StreamHeaderSize, wire.WSHeaderSize}[f]
}

// framingOf returns a carrier connection's framing and the index the peer
// addresses this Link's frames to.
func framingOf(conn carrier.Conn) (framing, uint32, error) {
	switch c := conn.(type) {
	case *carrier.Datagram:
		return udpFraming, c.Index(), nil
	case *carrier.StreamLink:
		return streamFraming, c.Index(), nil
	case *carrier.WebSocket:
		return wsFraming, c.Index(), nil
	}
	return 0, 0, errors.New("unsupported carrier connection")
}

// NoiseChannel is one Link's encrypted messages on a carrier connection, after
// a Noise handshake. It owns the connection. One goroutine receives; sends
// are serialized.
type NoiseChannel struct {
	conn        carrier.Conn
	framing     framing
	keys        noise.Result
	peer        ed25519.PublicKey
	created     time.Time
	localIndex  uint32
	remoteIndex uint32
	short       uint16 // peer UDP alias or shared TCP alias, zero on legacy Links

	sendMu     sync.Mutex
	streamSeal *noise.StreamSealer
	dgramSeal  *noise.DatagramSealer
	sendBuffer []byte
	frames     [maxBatch][]byte

	streamOpen *noise.StreamOpener
	dgramOpen  *noise.DatagramOpener
	// leftover holds messages received with the HELLO exchange.
	leftoverMu sync.Mutex
	leftover   []*packetbuf.Buffer
	// pendingErr defers a clean PeerClosedError received in the same batch as
	// preceding data frames so those frames are delivered first.
	pendingErr error
	// resend answers a repeated UDP Init: the Resp the responder sent.
	resend []byte
	credit *credit
	// closeReason is the CLOSE reason plus one, once a reason is known.
	closeReason atomic.Uint32
	once        sync.Once
}

// DialConfig is what the dialer knows before the handshake.
type DialConfig struct {
	Identity ed25519.PrivateKey
	Peer     ed25519.PublicKey
	Suite    noise.Suite
	KEX      noise.KEX
	Carrier  noise.Carrier
}

// Authorize maps a handshake's initiator to its Ed25519 identity, or rejects
// an unknown initiator or a key exchange no network it shares allows.
type Authorize func(noise.Initiation) (ed25519.PublicKey, error)

// StreamIndex returns a fresh index for a Link this side opens on a TCP,
// WebSocket connection to peer.
func StreamIndex(local, peer ed25519.PublicKey) uint32 {
	lower := bytes.Compare(local, peer) < 0
	for {
		var raw [4]byte
		rand.Read(raw[:])
		index := binary.BigEndian.Uint32(raw[:])&^wire.IndexHighBit | map[bool]uint32{true: wire.IndexHighBit}[lower]
		if wire.ValidStreamIndex(index, lower) {
			return index
		}
	}
}

func (c *NoiseChannel) ID() string              { return hex.EncodeToString(c.keys.LinkID[:]) }
func (c *NoiseChannel) Peer() ed25519.PublicKey { return c.peer }
func (c *NoiseChannel) Suite() noise.Suite      { return c.keys.Suite }
func (c *NoiseChannel) KEX() noise.KEX          { return c.keys.KEX }
func (c *NoiseChannel) Created() time.Time      { return c.created }
func (c *NoiseChannel) NeedsRekey() bool        { return time.Since(c.created) >= maxLinkAge }
func (c *NoiseChannel) RenewalDue(after time.Duration) bool {
	return time.Since(c.created) >= min(after, maxLinkAge)
}
func (c *NoiseChannel) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *NoiseChannel) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// PeerClosedError is a CLOSE from the peer, with its reason.
type PeerClosedError struct{ Reason byte }

func (e PeerClosedError) Error() string {
	return fmt.Sprintf("peer closed the Link, reason %d", e.Reason)
}

// closeFor records why the Link ends; the first reason is the one CLOSE
// states.
func (c *NoiseChannel) closeFor(reason byte) {
	c.closeReason.CompareAndSwap(0, uint32(reason)+1)
}

// Close ends the Link; on a shared connection the peer learns it, and why,
// by CLOSE.
func (c *NoiseChannel) Close() error {
	c.once.Do(func() {
		if c.credit != nil {
			reason := byte(wire.CloseNormal)
			if r := c.closeReason.Load(); r != 0 {
				reason = byte(r - 1)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			c.sendExempt(ctx, wire.AppendClose(nil, reason))
			cancel()
		}
		c.leftoverMu.Lock()
		packetbuf.ReleaseAll(c.leftover)
		c.leftover = nil
		c.leftoverMu.Unlock()
	})
	return c.conn.Close()
}

// UseKernelWriteBacklog removes the carrier's unsent-byte bound when byte
// streams share this Link.
func (c *NoiseChannel) UseKernelWriteBacklog() error {
	if native, ok := c.conn.(carrier.WriteBacklog); ok {
		return native.UseKernelWriteBacklog()
	}
	return nil
}

// TCPInfo reports the carrier's kernel TCP connection, when it has one.
func (c *NoiseChannel) TCPInfo() (carrier.TCPInfo, bool) {
	if r, ok := c.conn.(carrier.TCPInfoReporter); ok {
		return r.TCPInfo()
	}
	return carrier.TCPInfo{}, false
}

// MTUErrors are the carrier's counts of messages too large for the path.
func (c *NoiseChannel) MTUErrors() carrier.MTUErrors {
	if r, ok := c.conn.(carrier.MTUReporter); ok {
		return r.MTUErrors()
	}
	return carrier.MTUErrors{}
}

// ReceiveWindow reports the kernel's receive buffer of a TCP connection.
func (c *NoiseChannel) ReceiveWindow() (int, bool) {
	if native, ok := c.conn.(carrier.ReceiveWindowed); ok {
		return native.ReceiveWindow()
	}
	return 0, false
}

// DialChannel runs the initiator's handshake on conn, which it closes on
// failure.
func DialChannel(parent context.Context, conn carrier.Conn, cfg DialConfig) (channel *NoiseChannel, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	f, index, err := framingOf(conn)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, handshakeTimeout)
	defer cancel()
	offer := compactOffer(conn)
	initiator, err := noise.NewInitiator(noise.InitiatorConfig{Parameters: offer, Identity: cfg.Identity, Peer: cfg.Peer, Suite: cfg.Suite, KEX: cfg.KEX, Carrier: cfg.Carrier, Index: index})
	if err != nil {
		return nil, err
	}
	msg1, err := initiator.Message1()
	if err != nil {
		return nil, err
	}
	var init []byte
	switch f {
	case udpFraming:
		init = wire.AppendUDPInit(nil, byte(cfg.Suite), msg1)
	default:
		init = appendHandshakeFrame(nil, f, index, append([]byte{byte(cfg.Suite)}, msg1...))
	}
	msg2, err := awaitResp(ctx, conn, f, index, init)
	if err != nil {
		return nil, err
	}
	keys, err := initiator.ReadMessage2(msg2)
	if err != nil {
		return nil, err
	}
	remote := index
	if f == udpFraming {
		remote = keys.PeerIndex
	} else if keys.PeerIndex != index {
		return nil, errors.New("handshake index differs from the frame's")
	}
	short, err := confirmCompact(conn, offer, keys.PeerParameters)
	if err != nil {
		return nil, err
	}
	c, err := newChannel(conn, f, keys, cfg.Peer, index, remote)
	if err == nil {
		c.setCompact(short)
	}
	return c, err
}

// awaitResp sends init and returns the peer's message 2, sending init again
// every retransmitInterval on UDP.
func awaitResp(ctx context.Context, conn carrier.Conn, f framing, index uint32, init []byte) ([]byte, error) {
	if err := conn.Send(ctx, init); err != nil {
		return nil, err
	}
	for {
		readCtx, cancel := ctx, context.CancelFunc(func() {})
		if f == udpFraming {
			readCtx, cancel = context.WithTimeout(ctx, retransmitInterval)
		}
		frames, err := conn.ReceiveOwnedBatch(readCtx)
		cancel()
		if err != nil {
			if f == udpFraming && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				if err := conn.Send(ctx, init); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		var msg2 []byte
		for _, frame := range frames {
			if msg2 == nil {
				msg2 = respBody(f, index, frame.Data)
			}
		}
		packetbuf.ReleaseAll(frames)
		if msg2 != nil {
			return msg2, nil
		}
		if f != udpFraming {
			return nil, errors.New("unexpected frame before message 2")
		}
	}
}

// respBody returns a copy of message 2 from a Resp frame, or nil.
func respBody(f framing, index uint32, frame []byte) []byte {
	var body []byte
	switch f {
	case udpFraming:
		if receiver, ok := wire.UDPReceiver(frame); ok && frame[0] == wire.UDPResp && receiver == index {
			body = frame[wire.UDPRespHeaderSize:]
		}
	case streamFraming:
		body = frame[wire.StreamHeaderSize:]
	case wsFraming:
		body = frame[wire.WSHeaderSize:]
	}
	if len(body) == 0 || len(body) > noise.MaxMessage2 {
		return nil
	}
	return bytes.Clone(body)
}

// appendHandshakeFrame frames a handshake body on a TCP or WebSocket Link.
func appendHandshakeFrame(dst []byte, f framing, index uint32, body []byte) []byte {
	if f == wsFraming {
		return append(binary.BigEndian.AppendUint32(dst, index), body...)
	}
	header := make([]byte, wire.StreamHeaderSize)
	wire.PutStreamHeader(header, index, len(body))
	return append(append(dst, header...), body...)
}

// AcceptChannel runs the responder's handshake on conn, whose first frame is
// the peer's message 1. It closes conn on failure.
func AcceptChannel(parent context.Context, conn carrier.Conn, kind noise.Carrier, identity ed25519.PrivateKey, replay *noise.ReplayFilter, authorize Authorize) (channel *NoiseChannel, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	f, index, err := framingOf(conn)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, handshakeTimeout)
	defer cancel()
	frames, err := conn.ReceiveOwnedBatch(ctx)
	if err != nil {
		return nil, err
	}
	defer packetbuf.ReleaseAll(frames)
	first := frames[0].Data
	var suite byte
	var msg1 []byte
	switch f {
	case udpFraming:
		if len(first) < 2 || first[0] != wire.UDPInit {
			return nil, errors.New("first frame is not message 1")
		}
		suite, msg1 = first[1], first[2:]
	default:
		body := first[f.header():]
		if len(body) < 2 {
			return nil, errors.New("first frame is not message 1")
		}
		suite, msg1 = body[0], body[1:]
	}
	var peer ed25519.PublicKey
	var short uint16
	msg2, keys, err := noise.Respond(identity, noise.Suite(suite), kind, msg1, replay, func(in noise.Initiation) (noise.Response, error) {
		var err error
		if peer, err = authorize(in); err != nil {
			return noise.Response{}, err
		}
		if f != udpFraming {
			lower := bytes.Compare(peer, identity.Public().(ed25519.PublicKey)) < 0
			if in.Index != index || !wire.ValidStreamIndex(index, lower) {
				return noise.Response{}, errors.New("invalid Link index")
			}
		}
		var params []byte
		params, short = answerCompact(conn, in.Parameters)
		return noise.Response{Index: index, Parameters: params}, nil
	})
	if err != nil {
		return nil, err
	}
	remote := index
	var resp []byte
	if f == udpFraming {
		remote = keys.PeerIndex
		resp = wire.AppendUDPResp(nil, remote, msg2)
	} else {
		resp = appendHandshakeFrame(nil, f, index, msg2)
	}
	if err := conn.Send(ctx, resp); err != nil {
		return nil, err
	}
	c, err := newChannel(conn, f, keys, peer, index, remote)
	if err != nil {
		return nil, err
	}
	if f == udpFraming {
		c.resend = resp
	}
	c.setCompact(short)
	return c, nil
}

func newChannel(conn carrier.Conn, f framing, keys noise.Result, peer ed25519.PublicKey, local, remote uint32) (*NoiseChannel, error) {
	c := &NoiseChannel{conn: conn, framing: f, keys: keys, peer: bytes.Clone(peer), created: time.Now(), localIndex: local, remoteIndex: remote}
	var err error
	if f == udpFraming {
		if c.dgramSeal, err = noise.NewDatagramSealer(keys.Suite, keys.Send); err == nil {
			c.dgramOpen, err = noise.NewDatagramOpener(keys.Suite, keys.Receive)
		}
	} else if c.streamSeal, err = noise.NewStreamSealer(keys.Suite, keys.Send); err == nil {
		c.streamOpen, err = noise.NewStreamOpener(keys.Suite, keys.Receive)
	}
	if err != nil {
		return nil, err
	}
	if s, ok := conn.(*carrier.StreamLink); ok && s.Shared() {
		c.credit = newStreamCredit(s)
	}
	if a, ok := conn.(carrier.Authenticatable); ok {
		a.Authenticated()
	}
	return c, nil
}

func (c *NoiseChannel) setCompact(i uint16) {
	c.short = i
	if c.credit != nil {
		c.credit.compact = i != 0
	}
}

// newStreamCredit grants each Link on a shared connection its receive buffer
// divided by the Links on it, whether or not the others carry anything. So a
// Link that alone carries data has at most that share in flight: with 16 MiB
// buffers and two Links, 8 MiB, which at an 86 ms round trip carries about
// 770 Mbit/s where the connection could carry 1 Gbit/s. Measured with
// TestLinkFillsBDPAndSNATAutotunes when its Link was hole-punched: the
// sender's TCP was application-limited with 5880 segments in flight and its
// writer waited in SendBatch's credit loop. That test uses direct Links.
func newStreamCredit(s *carrier.StreamLink) *credit {
	return newCredit(func() uint64 {
		win, ok := s.ReceiveWindow()
		if !ok || win <= 0 {
			return 0
		}
		return uint64(win) / uint64(s.SharedLinks())
	}, func(win uint64) {
		s.SetQueueLimit(int64(win))
	})
}

// Share makes this Link one of several on its TCP connection, which its
// HELLO showed to be hole-punched; the Links then send on credit. It must
// be called before the Link starts.
func (c *NoiseChannel) Share() bool {
	s, ok := c.conn.(*carrier.StreamLink)
	if !ok {
		return false
	}
	s.Stream().Share()
	c.credit = newStreamCredit(s)
	c.credit.compact = c.short != 0
	return true
}

func (c *NoiseChannel) Send(ctx context.Context, payload []byte) error {
	return c.SendBatch(ctx, [][]byte{payload})
}

// SendBatch seals and sends messages in order. On a shared connection it
// sends what the peer's credit allows and waits for more.
func (c *NoiseChannel) SendBatch(ctx context.Context, payloads [][]byte) error {
	if len(payloads) == 0 || len(payloads) > maxBatch {
		return errors.New("invalid Link batch size")
	}
	for _, payload := range payloads {
		if len(payload) == 0 || len(payload) > wire.MaxPlaintext {
			return errors.New("invalid Link message size")
		}
	}
	if c.credit == nil {
		return c.send(ctx, payloads)
	}
	for len(payloads) > 0 {
		n, err := c.credit.take(ctx, payloads)
		if err != nil {
			return err
		}
		if err := c.send(ctx, payloads[:n]); err != nil {
			return err
		}
		payloads = payloads[n:]
	}
	return nil
}

// sendExempt sends a message credit does not bound.
func (c *NoiseChannel) sendExempt(ctx context.Context, payload []byte) error {
	return c.send(ctx, [][]byte{payload})
}

func (c *NoiseChannel) send(ctx context.Context, payloads [][]byte) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	needed := 0
	for _, payload := range payloads {
		needed += c.headerSize(payload) + len(payload) + noise.TagSize
	}
	if cap(c.sendBuffer) < needed {
		c.sendBuffer = make([]byte, 0, needed)
	}
	out := c.sendBuffer[:0]
	frames := c.frames[:len(payloads)]
	defer clear(frames)
	for i, payload := range payloads {
		start := len(out)
		header := c.headerSize(payload)
		out = out[:start+header]
		h := out[start:]
		// Public Send accepts immutable messages. The owned Link writer already
		// packed IP in place, so only external callers need the staging copy.
		if c.short != 0 && wire.CanCompactIP(payload) {
			packed := out[len(out) : len(out)+len(payload)-1]
			packed[0] = wire.CompactIP | payload[1]
			copy(packed[1:], payload[2:])
			payload = packed
		}
		switch c.framing {
		case udpFraming:
			n := c.dgramSeal.Next()
			switch header {
			case wire.CompactUDPHeader:
				wire.PutShortUDP(h, c.short, n)
			case wire.SyncUDPHeader:
				wire.PutSyncUDP(h, c.short, n)
			default:
				wire.PutUDPDataHeader(h, c.remoteIndex, uint32(n))
			}
			out = c.dgramSeal.Seal(out, n, h, payload)
		case streamFraming:
			if c.short != 0 {
				wire.PutShortTCP(h, c.short, len(payload)+noise.TagSize)
			} else {
				wire.PutStreamHeader(h, c.remoteIndex, len(payload)+noise.TagSize)
			}
			out = c.streamSeal.Seal(out, h, payload)
		case wsFraming:
			binary.BigEndian.PutUint32(h, c.remoteIndex)
			out = c.streamSeal.Seal(out, h, payload)
		}
		frames[i] = out[start:]
	}
	if c.short != 0 && c.framing == streamFraming {
		return c.conn.(*carrier.StreamLink).SendCompact(ctx, out)
	}
	if writer, ok := c.conn.(carrier.FrameWriter); ok {
		return writer.SendFrames(ctx, out)
	}
	if batch, ok := c.conn.(carrier.BatchSender); ok {
		return batch.SendBatch(ctx, frames)
	}
	for _, frame := range frames {
		if err := c.conn.Send(ctx, frame); err != nil {
			return err
		}
	}
	return nil
}

// Receive returns the next message; the HELLO exchange uses it before the
// Link starts.
func (c *NoiseChannel) Receive(ctx context.Context) ([]byte, error) {
	buffers, err := c.ReceiveOwnedBatch(ctx)
	if err != nil {
		return nil, err
	}
	first := bytes.Clone(buffers[0].Data)
	buffers[0].Release()
	c.leftoverMu.Lock()
	c.leftover = append(buffers[1:len(buffers):len(buffers)], c.leftover...)
	c.leftoverMu.Unlock()
	return first, nil
}

// ReceiveOwnedBatch returns at least one opened message; each buffer's Data
// is the plaintext, and the caller owns the buffers.
func (c *NoiseChannel) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	c.leftoverMu.Lock()
	out := c.leftover
	c.leftover = nil
	c.leftoverMu.Unlock()
	if len(out) > 0 {
		return out, nil
	}
	if c.pendingErr != nil {
		err := c.pendingErr
		c.pendingErr = nil
		return nil, err
	}
	for {
		frames, err := c.conn.ReceiveOwnedBatch(ctx)
		if errors.Is(err, carrier.ErrCreditOverrun) {
			c.closeFor(wire.CloseCredit)
		}
		if err != nil {
			return nil, err
		}
		count := 0
		for i, frame := range frames {
			plain, err := c.open(ctx, frame.Data)
			if err != nil {
				var peerClosed PeerClosedError
				if errors.As(err, &peerClosed) {
					packetbuf.ReleaseAll(frames[i:])
					if count > 0 {
						clear(frames[count:])
						c.pendingErr = err
						if k, ok := c.conn.(carrier.Keepalive); ok {
							k.Alive()
						}
						return frames[:count], nil
					}
					return nil, err
				}
				c.closeFor(wire.CloseProtocol)
				packetbuf.ReleaseAll(frames)
				return nil, err
			}
			if plain == nil {
				frame.Release()
				continue
			}
			frame.Data = plain
			frames[count] = frame
			count++
		}
		clear(frames[count:])
		if count > 0 {
			if k, ok := c.conn.(carrier.Keepalive); ok {
				k.Alive()
			}
			return frames[:count], nil
		}
	}
}

// open returns a frame's plaintext, opened in place, or nil for a frame the
// Link drops: a replayed or forged datagram, a repeated Init or Resp, or a
// CREDIT, which it applies.
func (c *NoiseChannel) open(ctx context.Context, frame []byte) ([]byte, error) {
	var plain []byte
	if len(frame) == 0 {
		return nil, nil
	}
	header := c.framing.header()
	if c.framing == udpFraming {
		if frame[0] == wire.UDPInit {
			if c.resend != nil {
				c.conn.Send(ctx, c.resend)
			}
			return nil, nil
		}
		var n uint64
		var low uint32
		if c.short != 0 {
			_, counter, size := wire.CompactDatagram(frame)
			if size == 0 {
				return nil, nil
			}
			low = uint32(counter)
			header = size
			n = counter
			if size == wire.CompactUDPHeader {
				n = c.dgramOpen.Counter24(low)
			}
		} else {
			if frame[0] != wire.UDPData || len(frame) <= header+noise.TagSize {
				return nil, nil
			}
			low = wire.UDPCounterLow(frame)
			n = c.dgramOpen.Counter(low)
		}
		tag := [wire.TagSize]byte(frame[len(frame)-wire.TagSize:])
		opened, highest, err := c.dgramOpen.Open(n, frame[:header], frame[header:])
		if err != nil {
			return nil, nil
		}
		if highest {
			if d, ok := c.conn.(*carrier.Datagram); ok {
				d.Roamed(tag)
			}
		}
		plain = opened
	} else {
		if len(frame) <= header+noise.TagSize {
			return nil, errors.New("short encrypted frame")
		}
		aad := frame[:header]
		if c.framing == streamFraming {
			if (frame[4]&0x80 != 0) != (c.short != 0) {
				return nil, errors.New("unexpected stream framing")
			}
			if c.short != 0 {
				aad = frame[header-wire.CompactTCPHeader : header]
				wire.PutShortTCP(aad, c.short, len(frame)-header)
			}
		}
		opened, err := c.streamOpen.Open(aad, frame[header:])
		if err != nil {
			return nil, err
		}
		plain = opened
	}
	if c.short != 0 {
		var err error
		plain, err = restoreIP(frame, plain, header)
		if err != nil {
			return nil, err
		}
	}
	if c.credit != nil && len(plain) > 0 {
		switch plain[0] {
		case wire.MsgCredit:
			limit, err := wire.ParseCredit(plain)
			if err != nil {
				return nil, err
			}
			c.credit.grant(limit)
			return nil, nil
		case wire.MsgClose:
			reason, err := wire.ParseClose(plain)
			if err != nil {
				return nil, err
			}
			return nil, PeerClosedError{Reason: reason}
		}
		if update, ok := c.credit.consumed(plain); ok {
			if err := c.sendExempt(ctx, wire.AppendCredit(nil, update)); err != nil {
				return nil, err
			}
		}
	}
	return plain, nil
}

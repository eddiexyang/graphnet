package carrier

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsBufSize    = 64 * 1024
	wsOpCont     = 0x0
	wsOpBinary   = 0x2
	wsOpClose    = 0x8
	wsOpPing     = 0x9
	wsOpPong     = 0xa
	wsMaxControl = 125
)

// WebSocketAcceptKey computes the RFC 6455 Sec-WebSocket-Accept header value.
func WebSocketAcceptKey(clientKey string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(strings.TrimSpace(clientKey)))
	_, _ = h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// wsFrameConn reads and writes RFC 6455 binary messages directly over a
// net.Conn (TCP or TLS) with 64 KiB buffered I/O and word-wide XOR masking.
type wsFrameConn struct {
	conn       net.Conn
	br         *bufio.Reader
	bw         *bufio.Writer
	clientMask bool

	readMu sync.Mutex

	writeMu  sync.Mutex
	maskBuf  []byte
	randPool [4096]byte
	randPos  int
	closed   bool
}

func newWSFrameConn(conn net.Conn, br *bufio.Reader, clientMask bool) *wsFrameConn {
	if br == nil || br.Size() < wsBufSize {
		br = bufio.NewReaderSize(conn, wsBufSize)
	}
	return &wsFrameConn{
		conn:       conn,
		br:         br,
		bw:         bufio.NewWriterSize(conn, wsBufSize),
		clientMask: clientMask,
		randPos:    len([4096]byte{}),
	}
}

func (c *wsFrameConn) nextMaskKey() ([4]byte, error) {
	if c.randPos+4 > len(c.randPool) {
		if _, err := io.ReadFull(rand.Reader, c.randPool[:]); err != nil {
			return [4]byte{}, err
		}
		c.randPos = 0
	}
	var key [4]byte
	copy(key[:], c.randPool[c.randPos:c.randPos+4])
	c.randPos += 4
	return key, nil
}

// maskBytes XORs src into dst starting at mask offset pos, returning the updated pos.
// dst and src may alias (in-place unmasking) or be disjoint (client masking).
func maskBytes(dst, src []byte, key [4]byte, pos int) int {
	n := len(src)
	i := 0
	for i < n && pos != 0 {
		dst[i] = src[i] ^ key[pos]
		pos = (pos + 1) & 3
		i++
	}
	if n-i >= 8 {
		k32 := binary.LittleEndian.Uint32(key[:])
		k64 := uint64(k32) | (uint64(k32) << 32)
		for i+8 <= n {
			v := binary.LittleEndian.Uint64(src[i:]) ^ k64
			binary.LittleEndian.PutUint64(dst[i:], v)
			i += 8
		}
	}
	for i < n {
		dst[i] = src[i] ^ key[pos]
		pos = (pos + 1) & 3
		i++
	}
	return pos
}

func (c *wsFrameConn) writeFrameLocked(opcode byte, payload []byte) error {
	if err := c.bufferFrameLocked(opcode, payload); err != nil {
		return err
	}
	return c.bw.Flush()
}

// bufferFrameLocked writes one frame into the write buffer.
func (c *wsFrameConn) bufferFrameLocked(opcode byte, payload []byte) error {
	if c.closed {
		return net.ErrClosed
	}
	var hdr [14]byte
	hdr[0] = 0x80 | opcode
	hlen := 2
	n := len(payload)
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hlen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hlen = 10
	}
	if c.clientMask {
		key, err := c.nextMaskKey()
		if err != nil {
			return err
		}
		hdr[1] |= 0x80
		copy(hdr[hlen:hlen+4], key[:])
		hlen += 4
		if _, err := c.bw.Write(hdr[:hlen]); err != nil {
			return err
		}
		if n > 0 {
			if cap(c.maskBuf) < n {
				c.maskBuf = make([]byte, n)
			}
			out := c.maskBuf[:n]
			maskBytes(out, payload, key, 0)
			if _, err := c.bw.Write(out); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := c.bw.Write(hdr[:hlen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.bw.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// readMessage reads one binary message, which may span continuation frames,
// answering pings on the way. limit bounds the message.
func (c *wsFrameConn) readMessage(limit int) (*packetbuf.Buffer, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var msg *packetbuf.Buffer
	size := 0
	fail := func(err error) (*packetbuf.Buffer, error) {
		if msg != nil {
			msg.Release()
		}
		return nil, err
	}
	for {
		var h2 [2]byte
		if _, err := io.ReadFull(c.br, h2[:]); err != nil {
			return fail(err)
		}
		fin := h2[0]&0x80 != 0
		if h2[0]&0x70 != 0 {
			return fail(errors.New("websocket: non-zero RSV bits"))
		}
		opcode := h2[0] & 0x0f
		masked := h2[1]&0x80 != 0
		// RFC 6455: a server requires masked client frames; a client requires
		// unmasked server frames.
		if masked == c.clientMask {
			return fail(errors.New("websocket: invalid mask bit"))
		}
		plen := int(h2[1] & 0x7f)
		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return fail(err)
			}
			plen = int(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return fail(err)
			}
			v := binary.BigEndian.Uint64(ext[:])
			if v > uint64(limit) {
				return fail(errors.New("websocket: message too large"))
			}
			plen = int(v)
		}
		var key [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, key[:]); err != nil {
				return fail(err)
			}
		}
		if opcode >= 0x8 {
			if !fin || plen > wsMaxControl {
				return fail(errors.New("websocket: invalid control frame"))
			}
			var ctrl [wsMaxControl]byte
			if _, err := io.ReadFull(c.br, ctrl[:plen]); err != nil {
				return fail(err)
			}
			if masked {
				maskBytes(ctrl[:plen], ctrl[:plen], key, 0)
			}
			switch opcode {
			case wsOpClose:
				return fail(io.EOF)
			case wsOpPing:
				c.writeMu.Lock()
				_ = c.writeFrameLocked(wsOpPong, ctrl[:plen])
				c.writeMu.Unlock()
			case wsOpPong:
			default:
				return fail(fmt.Errorf("websocket: unsupported control opcode %d", opcode))
			}
			continue
		}
		switch {
		case opcode == wsOpBinary && msg == nil:
			msg = packetbuf.Get(limit)
		case opcode == wsOpCont && msg != nil:
		default:
			return fail(errors.New("websocket: unexpected data frame"))
		}
		if size+plen > limit {
			return fail(errors.New("websocket: message too large"))
		}
		part := msg.Data[size : size+plen]
		if _, err := io.ReadFull(c.br, part); err != nil {
			return fail(err)
		}
		if masked {
			maskBytes(part, part, key, 0)
		}
		size += plen
		if fin {
			msg.Data = msg.Data[:size]
			return msg, nil
		}
	}
}

// buffered reports whether bytes of a next frame are already read.
func (c *wsFrameConn) buffered() bool { return c.br.Buffered() > 0 }

func (c *wsFrameConn) Close() error {
	c.writeMu.Lock()
	c.closed = true
	c.writeMu.Unlock()
	return c.conn.Close()
}

func (c *wsFrameConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return nil
	}
	return c.writeFrameLocked(wsOpClose, nil)
}
func (c *wsFrameConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsFrameConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsFrameConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsFrameConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsFrameConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// WebSocket carries one Link: each binary message is one frame
// [index 4][body].
type WebSocket struct {
	frameConn     *wsFrameConn
	socket        net.Conn
	local, remote net.Addr
	path          string
	index         uint32
	first         *packetbuf.Buffer
	eof           bool
	closeOnce     sync.Once
}

// maxWSMessage is a frame of the largest sealed Link message.
const maxWSMessage = wire.WSHeaderSize + wire.MaxStreamBody

func newWebSocket(conn net.Conn, br *bufio.Reader, socket net.Conn, local, remote net.Addr, path string, clientMask bool) *WebSocket {
	return &WebSocket{frameConn: newWSFrameConn(conn, br, clientMask), socket: socket, local: local, remote: remote, path: path}
}

// AcceptWebSocket takes an upgraded server connection and reads its first
// message, the peer's message 1, to learn the Link's index.
func AcceptWebSocket(ctx context.Context, conn net.Conn, br *bufio.Reader, socket net.Conn, local, remote net.Addr, path string) (*WebSocket, error) {
	w := newWebSocket(conn, br, socket, local, remote, path, false)
	frames, err := w.ReceiveOwnedBatch(ctx)
	if err != nil {
		w.Close()
		return nil, err
	}
	w.first = frames[0]
	w.index = binary.BigEndian.Uint32(w.first.Data)
	return w, nil
}

func (w *WebSocket) Index() uint32        { return w.index }
func (w *WebSocket) LocalAddr() net.Addr  { return w.local }
func (w *WebSocket) RemoteAddr() net.Addr { return w.remote }
func (w *WebSocket) EndpointPath() string { return w.path }

func (w *WebSocket) Close() error {
	var err error
	w.closeOnce.Do(func() {
		err = w.frameConn.Close()
		if w.first != nil {
			w.first.Release()
			w.first = nil
		}
	})
	return err
}

func (w *WebSocket) CloseWrite() error {
	return w.frameConn.CloseWrite()
}

func (w *WebSocket) UseKernelWriteBacklog() error {
	if w.socket == nil {
		return nil
	}
	if wrapper, ok := w.socket.(WriteBacklog); ok {
		return wrapper.UseKernelWriteBacklog()
	}
	return UseKernelTCPBacklog(w.socket)
}

// ReceiveWindow returns false for WebSocket links: behind a CDN or reverse proxy
// the local TCP socket terminates at the proxy hop (low RTT, small kernel buffer)
// rather than the remote peer, so mux uses its configured end-to-end window instead.
func (w *WebSocket) ReceiveWindow() (int, bool) {
	return 0, false
}

// Send writes one frame as one message.
func (w *WebSocket) Send(ctx context.Context, frame []byte) error {
	return w.SendBatch(ctx, [][]byte{frame})
}

// SendBatch writes each frame as its own message, flushed together.
func (w *WebSocket) SendBatch(ctx context.Context, frames [][]byte) error {
	c := w.frameConn
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	cleanup, err := deadline(ctx, c.conn.SetWriteDeadline)
	if err != nil {
		return err
	}
	defer cleanup()
	for _, frame := range frames {
		if len(frame) <= wire.WSHeaderSize || len(frame) > maxWSMessage {
			return errors.New("invalid WebSocket frame size")
		}
		if err := c.bufferFrameLocked(wsOpBinary, frame); err != nil {
			c.conn.Close()
			return ctxError(ctx, err)
		}
	}
	if err := c.bw.Flush(); err != nil {
		c.conn.Close()
		return ctxError(ctx, err)
	}
	return nil
}

func (w *WebSocket) Receive(ctx context.Context) ([]byte, error) {
	frames, err := w.ReceiveOwnedBatch(ctx)
	if err != nil {
		return nil, err
	}
	defer packetbuf.ReleaseAll(frames)
	if len(frames) > 1 {
		return nil, errors.New("receive of one frame got several")
	}
	return append([]byte(nil), frames[0].Data...), nil
}

// ReceiveOwnedBatch reads one message and then whatever messages are already
// buffered, up to 32.
func (w *WebSocket) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	if w.first != nil {
		first := w.first
		w.first = nil
		return []*packetbuf.Buffer{first}, nil
	}
	if w.eof {
		return nil, io.EOF
	}
	cleanup, err := deadline(ctx, w.frameConn.conn.SetReadDeadline)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	var out []*packetbuf.Buffer
	for len(out) < 32 && (len(out) == 0 || w.frameConn.buffered()) {
		msg, err := w.frameConn.readMessage(maxWSMessage)
		if err != nil {
			if errors.Is(err, io.EOF) {
				w.eof = true
				if len(out) > 0 {
					return out, nil
				}
				return nil, io.EOF
			}
			packetbuf.ReleaseAll(out)
			w.Close()
			return nil, ctxError(ctx, err)
		}
		if len(msg.Data) <= wire.WSHeaderSize {
			msg.Release()
			packetbuf.ReleaseAll(out)
			w.Close()
			return nil, errors.New("invalid WebSocket frame size")
		}
		out = append(out, msg)
	}
	return out, nil
}

func WebSocketPath(u *url.URL) string {
	if u == nil || u.EscapedPath() == "" {
		return "/"
	}
	return u.EscapedPath()
}

// HeaderHasToken reports whether a comma-separated header such as Connection
// lists token, case-insensitively.
func HeaderHasToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// DialWebSocketAt performs an RFC 6455 HTTP/1.1 upgrade over TCP, or over
// TLS for a validated wss:// endpoint URL u.
// A wss:// endpoint is a gateway, CDN or reverse proxy that ends TLS; the
// Link's Noise handshake authenticates the peer, so its certificate is not
// checked. index is the Link's index.
func DialWebSocketAt(ctx context.Context, u *url.URL, family int, target netip.Addr, index uint32) (*WebSocket, error) {
	if (u.Scheme != "ws" && u.Scheme != "wss") || (family != 4 && family != 6) {
		return nil, errors.New("invalid WebSocket candidate")
	}
	parsed := u
	dialAddress, err := DialAddress(u, family, target)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	socket, err := DialTCP(ctx, dialer, "tcp"+strconv.Itoa(family), dialAddress)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = socket
	if u.Scheme == "wss" {
		tlsConn := tls.Client(socket, &tls.Config{ServerName: parsed.Hostname(), NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			socket.Close()
			return nil, err
		}
		conn = tlsConn
	}

	cleanup, err := deadline(ctx, conn.SetDeadline)
	if err != nil {
		conn.Close()
		return nil, err
	}
	var keyRaw [16]byte
	if _, err := io.ReadFull(rand.Reader, keyRaw[:]); err != nil {
		cleanup()
		conn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])
	path := WebSocketPath(parsed)

	reqText := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, parsed.Host, wsKey,
	)
	if err := writeFull(conn, []byte(reqText)); err != nil {
		cleanup()
		conn.Close()
		return nil, ctxError(ctx, err)
	}

	br := bufio.NewReaderSize(conn, wsBufSize)
	req := &http.Request{Method: http.MethodGet, URL: parsed}
	resp, err := http.ReadResponse(br, req)
	cleanup()
	if err != nil {
		conn.Close()
		return nil, ctxError(ctx, err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		if resp.Body != nil {
			resp.Body.Close()
		}
		conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: status %d", resp.StatusCode)
	}
	if !HeaderHasToken(resp.Header, "Upgrade", "websocket") ||
		!HeaderHasToken(resp.Header, "Connection", "upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != WebSocketAcceptKey(wsKey) ||
		resp.Header.Get("Sec-WebSocket-Protocol") != "" {
		conn.Close()
		return nil, errors.New("invalid WebSocket upgrade response")
	}
	w := newWebSocket(conn, br, socket, socket.LocalAddr(), socket.RemoteAddr(), path, true)
	w.index = index
	return w, nil
}

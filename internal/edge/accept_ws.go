package edge

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/model"
)

type wsRawConnKey struct{}

func (m *Manager) acceptWebSocket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Origin") != "" {
		http.Error(w, "peer WebSocket upgrade required", http.StatusBadRequest)
		return
	}
	if !carrier.HeaderHasToken(r.Header, "Upgrade", "websocket") ||
		!carrier.HeaderHasToken(r.Header, "Connection", "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "invalid WebSocket upgrade headers", http.StatusBadRequest)
		return
	}
	clientKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if clientKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	// Peers never send an Origin or a query; the path must name a manual
	// WebSocket endpoint. TLS, if any, ended at a gateway, CDN or proxy.
	path := carrier.WebSocketPath(r.URL)
	if r.Header.Get("Origin") != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "invalid WebSocket upgrade", http.StatusBadRequest)
		return
	}
	if !m.allowsEndpoint(model.WS, path) && !m.allowsEndpoint(model.WSS, path) {
		http.NotFound(w, r)
		return
	}
	remoteAddr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return
	}
	remote := net.TCPAddrFromAddrPort(remoteAddr)
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if local == nil {
		return
	}
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Time{}) != nil || rc.SetWriteDeadline(time.Time{}) != nil {
		return
	}
	conn, brw, err := rc.Hijack()
	if err != nil {
		return
	}
	accept := carrier.WebSocketAcceptKey(clientKey)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if _, err := brw.WriteString(resp); err != nil || brw.Flush() != nil {
		conn.Close()
		return
	}
	rawSock, _ := r.Context().Value(wsRawConnKey{}).(net.Conn)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ws, err := carrier.AcceptWebSocket(ctx, conn, brw.Reader, rawSock, local, remote, path)
	if err != nil {
		return
	}
	// Whether the dialer used ws:// or wss:// shows in the candidate its
	// HELLO names.
	m.accept(ws, "")
}

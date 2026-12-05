package carrier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func wsFrame(index uint32, body []byte) []byte {
	out := make([]byte, wire.WSHeaderSize, wire.WSHeaderSize+len(body))
	out[0], out[1], out[2], out[3] = byte(index>>24), byte(index>>16), byte(index>>8), byte(index)
	return append(out, body...)
}

// The WebSocket dialer interoperates with a standard RFC 6455 server over ws
// and over wss, whose certificate it does not check: each frame is one binary
// message in both directions.
func TestWebSocketMessagesAndUnverifiedTLS(t *testing.T) {
	serverTLS := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"http/1.1"}}
	for _, kind := range []string{"ws", "wss"} {
		t.Run(kind, func(t *testing.T) {
			accepted := make(chan *websocket.Conn, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Origin") != "" || r.Header.Get("Sec-WebSocket-Protocol") != "" {
					t.Errorf("client sent Origin %q or a subprotocol", r.Header.Get("Origin"))
				}
				c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
				if err != nil {
					return
				}
				c.SetReadLimit(1 << 20)
				accepted <- c
			})
			rawLN, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ln := rawLN
			if kind == "wss" {
				ln = tls.NewListener(rawLN, serverTLS)
			}
			srv := &http.Server{Handler: handler}
			go srv.Serve(ln)
			t.Cleanup(func() { srv.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			client, err := DialWebSocketAt(ctx, mustURL(t, kind+"://"+rawLN.Addr().String()+"/peer"), 4, netip.Addr{}, 9)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if client.EndpointPath() != "/peer" || client.Index() != 9 {
				t.Fatalf("path %q index %d", client.EndpointPath(), client.Index())
			}
			server := <-accepted
			defer server.CloseNow()

			m1, m2 := wsFrame(9, bytes.Repeat([]byte("a"), 1200)), wsFrame(9, bytes.Repeat([]byte("b"), 9000))
			if err := client.SendBatch(ctx, [][]byte{m1, m2}); err != nil {
				t.Fatal(err)
			}
			for _, want := range [][]byte{m1, m2} {
				typ, got, err := server.Read(ctx)
				if err != nil || typ != websocket.MessageBinary || !bytes.Equal(got, want) {
					t.Fatalf("server read %d bytes: %v", len(got), err)
				}
			}
			for _, m := range [][]byte{m1, m2} {
				if err := server.Write(ctx, websocket.MessageBinary, m); err != nil {
					t.Fatal(err)
				}
			}
			var got [][]byte
			for len(got) < 2 {
				batch, err := client.ReceiveOwnedBatch(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, b := range batch {
					got = append(got, bytes.Clone(b.Data))
				}
				packetbuf.ReleaseAll(batch)
			}
			if !bytes.Equal(got[0], m1) || !bytes.Equal(got[1], m2) {
				t.Fatal("server to client messages changed")
			}
		})
	}
}

package agent

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// A connection over QUIC carries on, whole, while the side that dialed the
// QUIC Link moves it to another socket, as a client does when its network
// changes; the session is not reset.
func TestTCPConnectionSurvivesQUICMigration(t *testing.T) {
	agents, devices, state := graphAgents(t, model.QUIC, streamOptions{}, 2, 1)
	address, protocol := applicationAddress(state.Networks[0].Nodes[1].Address)
	listener, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: address, Port: 8082}, protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, conn)
		conn.(*gonet.TCPConn).CloseWrite()
	}()
	locals := func() map[string]bool {
		out := map[string]bool{}
		for _, a := range agents {
			for _, l := range a.Report() {
				if l.Transport == model.QUIC {
					out[l.Local] = true
				}
			}
		}
		return out
	}
	before := locals()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := devices[0].dialTCP(ctx, address, 8082, protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	payload := bytes.Repeat([]byte("moves with the client "), 8<<20/22)
	echo := make(chan []byte, 1)
	go func() {
		raw, _ := io.ReadAll(conn)
		echo <- raw
	}()
	for offset := 0; offset < len(payload); offset += 64 << 10 {
		if _, err := conn.Write(payload[offset:min(offset+64<<10, len(payload))]); err != nil {
			t.Fatal(err)
		}
		if offset == 1<<20 {
			for _, a := range agents {
				a.NetworkChanged(ctx)
			}
		}
	}
	conn.(interface{ CloseWrite() error }).CloseWrite()
	if got := <-echo; !bytes.Equal(got, payload) {
		t.Fatalf("echoed %d of %d bytes, or changed", len(got), len(payload))
	}
	moved := false
	for local := range locals() {
		moved = moved || !before[local]
	}
	if !moved {
		t.Fatal("no QUIC Link moved to another socket")
	}
	for i, a := range agents {
		c := a.Counters()
		if c["session_route_resets"] != 0 || c["session_exit_resets"] != 0 {
			t.Fatalf("agent %d reset a session: %v", i, c)
		}
	}
}

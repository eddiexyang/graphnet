package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// A node that closes after ResetSessions leaves no connection behind at the
// egress, which otherwise keeps each until its session is given up.
func TestResetSessionsReachesEgressBeforeClose(t *testing.T) {
	const conns = resetBatch + 50
	agents, devices, state := streamAgents(t, model.TCP)
	address := tcpip.AddrFrom4(state.Networks[0].Nodes[2].Address.As4())
	listener, err := gonet.ListenTCP(devices[2].stack, tcpip.FullAddress{NIC: 1, Addr: address, Port: 8091}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, conns)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var far []net.Conn
	for i := range conns {
		conn, err := devices[0].dialTCP(ctx, address, 8091, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		select {
		case server := <-accepted:
			defer server.Close()
			far = append(far, server)
		case <-ctx.Done():
			t.Fatalf("connection %d was not accepted", i)
		}
		if i%2 == 0 { // half-closed: the egress has read the FIN and goes on sending
			conn.CloseWrite()
			far[i].SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := far[i].Read(make([]byte, 1)); err != io.EOF {
				t.Fatal(err)
			}
		}
	}
	closing, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := agents[0].ResetSessions(closing); err != nil {
		t.Fatal(err)
	}
	agents[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for i, conn := range far {
		var err error
		for err == nil && time.Now().Before(deadline) {
			conn.SetWriteDeadline(deadline)
			if _, err = conn.Write([]byte("x")); err == nil {
				time.Sleep(time.Millisecond)
			}
		}
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("connection %d of %d outlived its node: %v", i, conns, err)
		}
	}
}

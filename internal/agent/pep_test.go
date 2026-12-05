package agent

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// Without the TCP proxy every carrier delivers TCP, UDP and ICMP as IP
// packets from A to C, TCP over a TCP Link included, and no Agent
// terminates TCP.
func TestPacketsWithoutTCPProxy(t *testing.T) {
	for _, carrier := range []model.Transport{model.UDP, model.TCP, model.WS, model.QUIC} {
		t.Run(string(carrier), func(t *testing.T) {
			agents, devices, state := streamAgents(t, carrier, func(s *model.State) { s.Networks[0].TCPProxy = false })
			nodes := state.Networks[0].Nodes
			transferApplication(t, devices[0], devices[2], nodes[2].Address)
			network := state.Networks[0].ID
			for i, agent := range agents {
				tcp := agent.state.Load().tcp[network]
				tcp.flows.mu.Lock()
				owned := len(tcp.flows.flows)
				tcp.flows.mu.Unlock()
				if owned != 0 || ingressCount(agent) != 0 {
					t.Fatalf("agent %d terminated TCP without the TCP proxy", i)
				}
			}

			devices[2].setUDP(make(chan []byte, 16))
			from, to := netip.AddrPortFrom(nodes[0].Address, 5000), netip.AddrPortFrom(nodes[2].Address, 5001)
			message := bytes.Repeat([]byte("datagram "), 100)
			got := sendUDP(t, devices[0], devices[2], ippkt.UDP(from, to, message))
			if _, _, payload, ok := testutil.UDPDatagram(got); !ok || !bytes.Equal(payload, message) {
				t.Fatal("the datagram changed")
			}

			icmp := make(chan []byte, 16)
			devices[2].channels.Lock()
			devices[2].icmp = icmp
			devices[2].channels.Unlock()
			echo := icmpTo(nodes[0].Address, nodes[2].Address)
			deadline := time.Now().Add(10 * time.Second)
			for {
				devices[0].packets <- kernelPacket{raw: bytes.Clone(echo)}
				select {
				case got := <-icmp:
					if !bytes.Equal(got[20:], echo[20:]) {
						t.Fatal("the ICMP message changed")
					}
					return
				case <-time.After(100 * time.Millisecond):
				}
				if time.Now().After(deadline) {
					t.Fatal("the ICMP message did not arrive")
				}
			}
		})
	}
}

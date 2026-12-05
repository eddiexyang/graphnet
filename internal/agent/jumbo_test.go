package agent

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// With a 9000-byte network MTU, a 9000-byte IP packet crosses two hops on
// every carrier and every mix of them, unchanged; each hop rebuilds the
// overlay header from the packet.
func TestJumboPacketsEveryCarrier(t *testing.T) {
	carriers := []model.Transport{model.UDP, model.TCP, model.WS, model.QUIC}
	pairs := [][2]model.Transport{{model.TCP, model.TCP}, {model.WS, model.WS}, {model.UDP, model.UDP}, {model.QUIC, model.QUIC}, {model.TCP, model.UDP}, {model.QUIC, model.WS}}
	for _, pair := range pairs {
		t.Run(fmt.Sprintf("%s-%s", pair[0], pair[1]), func(t *testing.T) {
			agents, devices, state := graphAgents(t, pair[0], streamOptions{}, 3, 2, func(s *model.State) {
				s.Networks[0].MTU = model.MaxMTU
				for i := range s.Agents {
					port := s.Agents[i].ListenPort
					s.Agents[i].Endpoints = nil
					for j, carrier := range carriers {
						s.Agents[i].Endpoints = append(s.Agents[i].Endpoints, model.Endpoint{ID: testutil.ID(200 + 4*i + j), Transport: carrier, Source: model.Manual, URL: fmt.Sprintf("%s://127.0.0.1:%d", carrier, port)})
					}
				}
				for i := range s.Networks[0].Edges {
					s.Networks[0].Edges[i].Transports = []model.Transport{pair[i]}
				}
				s.Networks[0].TCPProxy = false
			})
			nodes := state.Networks[0].Nodes
			for i, edge := range state.Networks[0].Edges {
				waitCarrier(t, agents[i], edge.ID, pair[i])
			}
			devices[2].setUDP(make(chan []byte, 16))
			from := netip.AddrPortFrom(nodes[0].Address, 5000)
			to := netip.AddrPortFrom(nodes[2].Address, 5001)
			message := bytes.Repeat([]byte("jumbo"), (model.MaxMTU-28)/5)
			message = append(message, make([]byte, model.MaxMTU-28-len(message))...)
			raw := testutil.UDPPacket(from, to, message)
			if len(raw) != model.MaxMTU {
				t.Fatalf("test packet of %d bytes", len(raw))
			}
			got := sendUDP(t, devices[0], devices[2], raw)
			if len(got) != len(raw) || !bytes.Equal(got[12:], raw[12:]) {
				t.Fatal("the 9000-byte packet changed on the way")
			}
		})
	}
}

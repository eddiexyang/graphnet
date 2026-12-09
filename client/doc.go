// Package client embeds a GraphNet client node in another application. The
// application hands it connections to IP destinations; the client sends them
// into the GraphNet network, which routes them.
//
// A client node is a full Agent on the network side: it connects to the
// controller, discovers and reports its endpoints, and reaches its peers with
// every transport, including NAT hole punching. It differs from an Agent only
// in what the embedding application does not need: it has no TUN interface
// (packet connections use a user-space stack), manages no host routes or gateway
// rules, accepts no inbound connections, and never carries other nodes'
// traffic. The controller marks its node as a client.
package client

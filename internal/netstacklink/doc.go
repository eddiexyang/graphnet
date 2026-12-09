// Package netstacklink is the gVisor link endpoint that stands in for a TUN
// device in the client SDK and in graphnet-benchsrv: the data plane reads the
// stack's packets from it and writes received packets into it.
package netstacklink

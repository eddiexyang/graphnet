package wire

import (
	"encoding/binary"
	"errors"
	"io"
)

// A streamproxy stream opens with a request, [length 2][JSON], and the far
// end answers with one status byte before relaying bytes.
const ProxyRequestLimit = 512

// Response statuses.
const (
	ProxyOK = 0
	// ProxyRefused: the target or next hop is unavailable.
	ProxyRefused = 1
	// ProxyLegacy: a hop toward the destination does not support resumable
	// connections.
	ProxyLegacy = 2
	// ProxyUnknown: the egress has no such resumable connection.
	ProxyUnknown = 3
	// ProxyOKAt answers a request with At: 8 bytes follow, the offset of the
	// first upstream byte the egress needs, which is what it has read.
	ProxyOKAt     = 4
	ProxyOKAtSize = 1 + 8
	// ProxyNoRoute: a hop has no route or no Link toward the destination
	// for now, as while routes converge. An older hop answers ProxyRefused.
	ProxyNoRoute = 5
	// ProxyEnded: the egress ended the connection after each end delivered
	// the other's end, so the asking end lacks only that news.
	ProxyEnded = 7
	// ProxyHopLimit: a hop exhausted the SYN's hop limit and sent ICMP Time
	// Exceeded to the source; the SYN is dropped, as a router drops it.
	ProxyHopLimit = 8
)

// WriteProxyRequest writes body, an encoded request, with its length prefix.
func WriteProxyRequest(w io.Writer, body []byte) error {
	if len(body) > ProxyRequestLimit {
		return errors.New("stream request too large")
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(body)))
	if err := writeAll(w, prefix[:]); err != nil {
		return err
	}
	return writeAll(w, body)
}

// ReadProxyRequest reads one length-prefixed request body.
func ReadProxyRequest(r io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(prefix[:]))
	if size == 0 || size > ProxyRequestLimit {
		return nil, errors.New("invalid stream request size")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

func writeAll(w io.Writer, raw []byte) error {
	for len(raw) > 0 {
		n, err := w.Write(raw)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(raw) {
			return io.ErrShortWrite
		}
		raw = raw[n:]
	}
	return nil
}

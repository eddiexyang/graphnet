package edge

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
)

// Reasons a handshake failed, as counted in handshake_failed_<reason>.
const (
	failUnknownPeer   = "unknown_peer"
	failKEXMismatch   = "kex_mismatch"
	failSuiteMismatch = "suite_mismatch"
	failHello         = "hello_rejected"
	failReplay        = "replay"
	failTimeout       = "timeout"
	// failRefused is a dialer's handshake the peer ended without answering.
	failRefused = "refused"
	// failUndecryptable is data that is no handshake of a known key, such as
	// a scanner's: it is only counted, never recorded as an event.
	failUndecryptable = "undecryptable"
)

var (
	errUnknownPeer = errors.New("unknown peer")
	errKEXMismatch = errors.New("key exchange differs from the network's")
)

type handshakeFailures struct {
	unknownPeer, kexMismatch, suiteMismatch, hello, replay, timeout, refused, undecryptable atomic.Uint64
}

func (h *handshakeFailures) counter(reason string) *atomic.Uint64 {
	switch reason {
	case failUnknownPeer:
		return &h.unknownPeer
	case failKEXMismatch:
		return &h.kexMismatch
	case failSuiteMismatch:
		return &h.suiteMismatch
	case failHello:
		return &h.hello
	case failReplay:
		return &h.replay
	case failTimeout:
		return &h.timeout
	case failRefused:
		return &h.refused
	}
	return &h.undecryptable
}

func (h *handshakeFailures) add(counters map[string]uint64) {
	for _, reason := range []string{failUnknownPeer, failKEXMismatch, failSuiteMismatch, failHello, failReplay, failTimeout, failRefused, failUndecryptable} {
		counters["handshake_failed_"+reason] = h.counter(reason).Load()
	}
}

// failureReason classifies a handshake error.
func failureReason(err error) string {
	switch {
	case errors.Is(err, errUnknownPeer):
		return failUnknownPeer
	case errors.Is(err, errKEXMismatch):
		return failKEXMismatch
	case errors.Is(err, noise.ErrHandshakeReplay):
		return failReplay
	case errors.Is(err, context.DeadlineExceeded):
		return failTimeout
	}
	return failUndecryptable
}

// handshakeFailed counts a failed handshake and records it, unless it was
// undecryptable data. network and edge are empty when unknown.
func (m *Manager) handshakeFailed(reason string, network, edge model.ID, transport model.Transport) {
	m.handshakeFailures.counter(reason).Add(1)
	if reason != failUndecryptable {
		m.recordEvent(model.AgentEvent{Kind: model.EventHandshakeFailed, NetworkID: network, EdgeID: edge, Transport: transport, Reason: reason})
	}
}

func (m *Manager) recordEvent(e model.AgentEvent) {
	if m.record != nil {
		m.record(e)
	}
}

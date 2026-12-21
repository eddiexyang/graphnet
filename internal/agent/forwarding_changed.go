package agent

import (
	"sync"

	"github.com/eddiexyang/graphnet/internal/model"
)

// changeSignal wakes every waiter at the next change: each wait returns a
// channel that the next fire closes.
type changeSignal struct {
	mu sync.Mutex
	ch chan struct{}
}

func (s *changeSignal) wait() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch == nil {
		s.ch = make(chan struct{})
	}
	return s.ch
}

func (s *changeSignal) fire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch != nil {
		close(s.ch)
		s.ch = nil
	}
}

// ForwardingChanged returns a channel closed at the next change of this
// node's configuration or routes. Take it before checking a route, so a
// change between the check and the wait is not missed.
func (r *DataPlane) ForwardingChanged() <-chan struct{} {
	return r.forwarding.wait()
}

// NetworkMTU returns the smallest MTU of the Networks in the configuration
// last committed, or 0 when the node is in none. A configuration that fails
// or rolls back never changes it, nor do route changes.
func (r *DataPlane) NetworkMTU() int {
	return int(r.networkMTU.Load())
}

// NetworkMTUChanged returns a channel closed at the next change of
// NetworkMTU. Take it before reading NetworkMTU, so a change between the
// read and the wait is not missed.
func (r *DataPlane) NetworkMTUChanged() <-chan struct{} {
	return r.mtuChanged.wait()
}

func (r *DataPlane) setNetworkMTU(networks []model.NetworkConfig) {
	mtu := 0
	for _, network := range networks {
		if mtu == 0 || network.MTU < mtu {
			mtu = network.MTU
		}
	}
	if r.networkMTU.Swap(int64(mtu)) != int64(mtu) {
		r.mtuChanged.fire()
	}
}

//go:build darwin || windows

package underlay

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// binder binds every socket to the interface of its address family, which
// it follows as the host's routes change.
type binder struct {
	name   string
	owned  func(int) bool
	logger *slog.Logger
	v4, v6 atomic.Int64
}

func platform(p *Policy, owned func(int) bool, logger *slog.Logger) error {
	if err := p.options.Validate(goos); err != nil {
		return err
	}
	if p.options.BindInterface == "" {
		return nil
	}
	b := &binder{name: p.options.BindInterface, owned: owned, logger: logger}
	if owned == nil {
		b.owned = func(int) bool { return false }
	}
	if b.name != Auto {
		// A named interface must exist when the Agent starts.
		if _, err := net.InterfaceByName(b.name); err != nil {
			return fmt.Errorf("--bind-interface %s: %w", b.name, err)
		}
	}
	b.update()
	p.control, p.watch = b.control, b.watch
	return nil
}

// resolve finds the interface of each address family, 0 for none.
func (b *binder) resolve() (v4, v6 int, err error) {
	if b.name != Auto {
		iface, err := net.InterfaceByName(b.name)
		if err != nil {
			return 0, 0, err
		}
		return iface.Index, iface.Index, nil
	}
	routes, err := defaultRoutes()
	if err != nil {
		return 0, 0, err
	}
	v4, v6 = chooseInterfaces(routes, b.owned)
	return v4, v6, nil
}

// update takes the current interfaces and reports whether they changed.
func (b *binder) update() bool {
	v4, v6, err := b.resolve()
	if err != nil {
		b.logger.Warn("cannot find the interface to bind the Agent's sockets to; they keep the one they had", "bind_interface", b.name, "error", err)
		return false
	}
	old4, old6 := b.v4.Swap(int64(v4)), b.v6.Swap(int64(v6))
	if old4 == int64(v4) && old6 == int64(v6) {
		return false
	}
	b.logger.Info("the Agent's sockets are bound to the interface", "bind_interface", b.name, "ipv4", interfaceName(v4), "ipv6", interfaceName(v6))
	return true
}

func interfaceName(index int) string {
	if index == 0 {
		return "none"
	}
	if iface, err := net.InterfaceByIndex(index); err == nil {
		return iface.Name
	}
	return fmt.Sprintf("index %d", index)
}

func (b *binder) control(network, _ string, c syscall.RawConn) error {
	family, index := 4, b.v4.Load()
	if strings.HasSuffix(network, "6") {
		family, index = 6, b.v6.Load()
	}
	if index == 0 {
		return nil
	}
	var set error
	if err := c.Control(func(fd uintptr) { set = bindSocket(fd, family, int(index)) }); err != nil {
		return err
	}
	if set != nil {
		return fmt.Errorf("bind the socket to interface %s: %w", interfaceName(int(index)), set)
	}
	return nil
}

// watch calls rebind after each settled change of the host's routes that
// changes the interfaces.
func (b *binder) watch(ctx context.Context, rebind func()) {
	changed := make(chan struct{}, 1)
	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	if err := subscribeRoutes(ctx, notify); err != nil {
		b.logger.Error("cannot follow route changes; the Agent's sockets stay bound to the interface they have", "error", err)
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		// A change of default route comes as several messages.
		settle := time.NewTimer(300 * time.Millisecond)
	burst:
		for {
			select {
			case <-ctx.Done():
				settle.Stop()
				return
			case <-changed:
			case <-settle.C:
				break burst
			}
		}
		if b.update() {
			rebind()
		}
	}
}

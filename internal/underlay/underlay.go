// Package underlay keeps an Agent's own traffic out of the GraphNet
// interfaces that a host routes traffic into. On Linux every socket of the
// Agent carries a firewall mark (SO_MARK) for the host's routing rules to
// match; on macOS and Windows every socket is bound to a host interface.
package underlay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"syscall"
	"unicode"
)

// Auto, as the interface to bind to, is the interface of the default route
// that is not a GraphNet interface, followed as routes change.
const Auto = "auto"

// Options says how the Agent's sockets avoid the GraphNet interfaces.
type Options struct {
	// FWMark, when nonzero, is the firewall mark of every socket (Linux).
	FWMark uint32
	// BindInterface, when set, is Auto or the name of the interface every
	// socket is bound to (macOS and Windows).
	BindInterface string
}

// ParseFWMark reads a firewall mark in decimal or 0x hexadecimal; empty is
// none.
func ParseFWMark(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	mark, err := strconv.ParseUint(s, 0, 32)
	if err != nil || mark == 0 {
		return 0, fmt.Errorf("--fwmark %q: must be a nonzero 32-bit mark, in decimal or 0x hexadecimal", s)
	}
	return uint32(mark), nil
}

// ParseBindInterface reads auto or an interface name; empty is none.
func ParseBindInterface(s string) (string, error) {
	if s == "" || s == Auto {
		return s, nil
	}
	if len(s) > 256 || strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r == '%' || r == '"' || r == '\'' || r == '\\' || r == '$'
	}) >= 0 {
		return "", fmt.Errorf("--bind-interface %q: must be auto or an interface name", s)
	}
	return s, nil
}

// Validate refuses an option the platform goos does not have.
func (o Options) Validate(goos string) error {
	if o.FWMark != 0 && goos != "linux" {
		return errors.New("--fwmark is supported only on Linux; use --bind-interface on macOS and Windows")
	}
	if o.BindInterface != "" && goos != "darwin" && goos != "windows" {
		if goos == "linux" {
			return errors.New("--bind-interface is supported only on macOS and Windows; use --fwmark on Linux")
		}
		return errors.New("--bind-interface is supported only on macOS and Windows")
	}
	return nil
}

// Args are the command-line flags that give o, for an installed service.
func (o Options) Args() []string {
	var args []string
	if o.FWMark != 0 {
		args = append(args, "--fwmark", fmt.Sprintf("%#x", o.FWMark))
	}
	if o.BindInterface != "" {
		args = append(args, "--bind-interface", o.BindInterface)
	}
	return args
}

// Policy applies Options to the Agent's sockets.
type Policy struct {
	options Options
	control func(network, address string, c syscall.RawConn) error
	watch   func(ctx context.Context, rebind func())
}

// New prepares the policy of options. owned reports the interfaces of the
// GraphNet devices this process has open, which Auto never picks.
func New(options Options, owned func(index int) bool, logger *slog.Logger) (*Policy, error) {
	if logger == nil {
		logger = slog.Default()
	}
	p := &Policy{options: options}
	if err := platform(p, owned, logger); err != nil {
		return nil, err
	}
	return p, nil
}

// Control is the socket option function of the policy, nil when there is
// none.
func (p *Policy) Control() func(network, address string, c syscall.RawConn) error {
	return p.control
}

// Watch follows the host's routes until ctx ends, and calls rebind when the
// interface the sockets are bound to changes: sockets bound before then go
// out of the old one. Without a bound interface it returns at once.
func (p *Policy) Watch(ctx context.Context, rebind func()) {
	if p.watch != nil {
		p.watch(ctx, rebind)
	}
}

// defaultRoute is a host route to 0.0.0.0/0 or ::/0.
type defaultRoute struct {
	// Family is 4 or 6.
	Family int
	Index  int
	// Metric orders the routes of a family; lower wins.
	Metric uint64
	// Scoped routes (macOS RTF_IFSCOPE) are used only by sockets bound to
	// their interface; an unscoped one wins over them.
	Scoped bool
}

// chooseInterfaces picks, for each family, the interface of the default
// route that is not a GraphNet interface: unscoped before scoped, then the
// lowest metric, then the first listed. 0 is none.
func chooseInterfaces(routes []defaultRoute, owned func(int) bool) (v4, v6 int) {
	var best [2]*defaultRoute
	for i := range routes {
		r := &routes[i]
		if r.Index <= 0 || owned(r.Index) || (r.Family != 4 && r.Family != 6) {
			continue
		}
		slot := &best[0]
		if r.Family == 6 {
			slot = &best[1]
		}
		b := *slot
		if b == nil || (b.Scoped && !r.Scoped) || (b.Scoped == r.Scoped && r.Metric < b.Metric) {
			*slot = r
		}
	}
	if best[0] != nil {
		v4 = best[0].Index
	}
	if best[1] != nil {
		v6 = best[1].Index
	}
	return v4, v6
}

package underlay

import (
	"errors"
	"fmt"
	"log/slog"
	"syscall"

	"golang.org/x/sys/unix"
)

func platform(p *Policy, _ func(int) bool, _ *slog.Logger) error {
	if err := p.options.Validate("linux"); err != nil {
		return err
	}
	if p.options.FWMark == 0 {
		return nil
	}
	mark := p.options.FWMark
	// A socket the mark cannot be set on fails the Agent's start, not each
	// connection later.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("check --fwmark: %w", err)
	}
	defer unix.Close(fd)
	if err := setMark(fd, mark); err != nil {
		return fmt.Errorf("--fwmark %#x: %w", mark, err)
	}
	p.control = func(_, _ string, c syscall.RawConn) error {
		var set error
		if err := c.Control(func(fd uintptr) { set = setMark(int(fd), mark) }); err != nil {
			return err
		}
		if set != nil {
			return fmt.Errorf("set the socket mark %#x: %w", mark, set)
		}
		return nil
	}
	return nil
}

func setMark(fd int, mark uint32) error {
	err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(int32(mark)))
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%w: setting a socket mark needs CAP_NET_ADMIN", err)
	}
	return err
}

//go:build !linux && !darwin && !windows

package underlay

import (
	"errors"
	"log/slog"
)

func platform(p *Policy, _ func(int) bool, _ *slog.Logger) error {
	if p.options.FWMark != 0 || p.options.BindInterface != "" {
		return errors.New("--fwmark and --bind-interface are not supported on this platform")
	}
	return nil
}

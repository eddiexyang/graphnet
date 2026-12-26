package gateway

import (
	"context"
	"errors"

	"github.com/eddiexyang/graphnet/internal/model"
)

// applyPlatform: macOS has no SNAT gateway, and a subnet in off mode needs no
// rules. The anchor an Agent from before route mode was removed filled for it
// is emptied.
func applyPlatform(ctx context.Context, id model.ID, entries []Entry) error {
	if automatic(entries) {
		return errors.New("SNAT gateway mode is supported only on Linux; use off on macOS")
	}
	anchor := "com.apple/graphnet_" + string(id)
	// Flush only our child anchor, never the host's root rules or shared states.
	if _, err := command(ctx, "pfctl", "", "-a", anchor, "-sr"); err != nil {
		return nil
	}
	_, err := command(ctx, "pfctl", "", "-a", anchor, "-F", "rules")
	return err
}

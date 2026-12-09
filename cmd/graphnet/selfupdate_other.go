//go:build !linux && !darwin && !windows

package main

import (
	"context"
	"errors"

	"github.com/eddiexyang/graphnet/internal/agentcontrolsync"
)

func managedUpdater(context.Context, string) (agentcontrolsync.Updater, error) { return nil, nil }
func runAgentUpdate([]string) error {
	return errors.New("managed updates require Linux, Windows or macOS")
}
func runUpdateHelper([]string) error { return errors.New("unsupported update helper platform") }

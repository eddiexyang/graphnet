//go:build !linux && !darwin && !windows

package resources

import "errors"

func processCPUSeconds() (float64, error) { return 0, errors.New("process CPU sampling unavailable") }

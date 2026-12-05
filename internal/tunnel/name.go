//go:build linux || windows

package tunnel

import (
	"crypto/rand"
	"encoding/hex"
)

// withName names an unnamed device.
func (c Config) withName() Config {
	if c.Name == "" {
		var raw [6]byte
		rand.Read(raw[:])
		c.Name = "gn" + hex.EncodeToString(raw[:])
	}
	return c
}

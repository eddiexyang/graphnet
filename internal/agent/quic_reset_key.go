package agent

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
)

// LoadQUICResetKey returns the QUIC stateless reset key kept at path,
// creating it on first use.
func LoadQUICResetKey(path string) ([32]byte, error) {
	var key [32]byte
	raw, err := os.ReadFile(path)
	if err == nil && len(raw) == len(key) {
		copy(key[:], raw)
		return key, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	rand.Read(key[:])
	return key, os.WriteFile(path, key[:], 0o600)
}

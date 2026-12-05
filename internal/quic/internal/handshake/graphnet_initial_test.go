package handshake

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
)

// expandLabel is TLS 1.3's HKDF-Expand-Label with an empty context, written
// apart from the code it checks.
func expandLabel(t *testing.T, secret []byte, label string, length int) []byte {
	t.Helper()
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(append(append(info, byte(len(full))), full...), 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The private version's Initial packets are protected as RFC 9001 section 5.2
// describes, with GraphNet's salt: keys derived here from the salt and the
// client's destination connection ID open a client Initial and unmask its
// header.
func TestGraphNetInitialProtection(t *testing.T) {
	salt := []byte{0x94, 0xfc, 0x74, 0x0d, 0x92, 0x92, 0x61, 0x85, 0xd5, 0x70, 0xde, 0xc4, 0x4c, 0x89, 0x50, 0x34, 0xe1, 0x40, 0x58, 0xbd}
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	initial, err := hkdf.Extract(sha256.New, connID.Bytes(), salt)
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []struct {
		perspective protocol.Perspective
		label       string
	}{{protocol.PerspectiveClient, "client in"}, {protocol.PerspectiveServer, "server in"}} {
		secret := expandLabel(t, initial, side.label, 32)
		key, iv, hp := expandLabel(t, secret, "quic key", 16), expandLabel(t, secret, "quic iv", 12), expandLabel(t, secret, "quic hp", 16)

		sealer, _ := NewInitialAEAD(connID, side.perspective, protocol.VersionGraphNet)
		header := []byte{0xc3, 0x07, 0x00, 0x70, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x40, 0x20, 0, 0, 0, 2}
		payload := bytes.Repeat([]byte{0x06}, 40)
		const pn = 2
		sealed := sealer.Seal(nil, payload, pn, header)

		block, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(block)
		nonce := bytes.Clone(iv)
		for i := range 8 {
			nonce[11-i] ^= byte(uint64(pn) >> (8 * i))
		}
		opened, err := aead.Open(nil, nonce, sealed, header)
		if err != nil || !bytes.Equal(opened, payload) {
			t.Fatalf("%s: an Initial sealed for the private version does not open with RFC 9001 keys: %v", side.label, err)
		}

		sample := sealed[:16]
		first, pnBytes := header[0], bytes.Clone(header[len(header)-4:])
		sealer.EncryptHeader(sample, &first, pnBytes)
		hpBlock, _ := aes.NewCipher(hp)
		mask := make([]byte, 16)
		hpBlock.Encrypt(mask, sample)
		if first != header[0]^(mask[0]&0x0f) {
			t.Fatalf("%s: first byte masked %#x, want %#x", side.label, first, header[0]^(mask[0]&0x0f))
		}
		for i := range pnBytes {
			if pnBytes[i] != header[len(header)-4+i]^mask[1+i] {
				t.Fatalf("%s: packet number byte %d masked wrongly", side.label, i)
			}
		}
	}
}

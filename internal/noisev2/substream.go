package noisev2

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/eddiexyang/graphnet/internal/wire"
	flynn "github.com/flynn/noise"
)

const (
	// SubstreamTagSize is the AEAD tag overhead on an ordered substream record.
	SubstreamTagSize = 16
)

// SubstreamCipher encrypts and decrypts in-order records on one transport
// substream derived from a Session. One writer and one reader may operate
// concurrently without contending on the control Session's locks or replay window.
type SubstreamCipher struct {
	session *Session
	send    flynn.Cipher
	recv    flynn.Cipher
	adLen   int
	sendAD  [64]byte
	recvAD  [64]byte
	sendSeq uint64
	recvSeq uint64
}

// NewSubstreamCipher derives independent directional AEAD keys for streamID.
func (s *Session) NewSubstreamCipher(streamID uint64) (*SubstreamCipher, error) {
	if !s.hasStreamRoots {
		return nil, errors.New("session does not support substream ciphers")
	}
	if time.Since(s.created) >= MaxSessionAge {
		return nil, ErrRekey
	}
	var idRaw [8]byte
	binary.BigEndian.PutUint64(idRaw[:], streamID)
	sk, err := hkdf.Key(sha256.New, s.sendStreamRoot[:], idRaw[:], "GraphNet/qstream/v1", 32)
	if err != nil {
		return nil, err
	}
	rk, err := hkdf.Key(sha256.New, s.recvStreamRoot[:], idRaw[:], "GraphNet/qstream/v1", 32)
	if err != nil {
		return nil, err
	}
	var sdk, rdk [32]byte
	copy(sdk[:], sk)
	copy(rdk[:], rk)
	fn := cipherFunction(s.suite)
	adLen := len(s.binding) + 16
	if adLen > 64 {
		return nil, errors.New("substream binding exceeds AD capacity")
	}
	c := &SubstreamCipher{
		session: s,
		send:    fn.Cipher(sdk),
		recv:    fn.Cipher(rdk),
		adLen:   adLen,
	}
	copy(c.sendAD[:], s.binding)
	copy(c.recvAD[:], s.binding)
	binary.BigEndian.PutUint64(c.sendAD[len(s.binding):], streamID)
	binary.BigEndian.PutUint64(c.recvAD[len(s.binding):], streamID)
	return c, nil
}

// SealRecordInPlace formats [4-byte ciphertext length][AEAD(kind || body)]
// directly inside dst, which must have capacity >= 4 + 1 + len(body) + SubstreamTagSize.
// Callers serialize writes on one SubstreamCipher.
func (c *SubstreamCipher) SealRecordInPlace(dst []byte, kind byte, body []byte) ([]byte, error) {
	plainLen := 1 + len(body)
	if plainLen > wire.MaxPlaintext {
		return nil, errors.New("invalid substream record size")
	}
	if c.sendSeq >= MaxMessages-1 || time.Since(c.session.created) >= MaxSessionAge {
		return nil, ErrRekey
	}
	total := 4 + plainLen + SubstreamTagSize
	if cap(dst) < total {
		return nil, errors.New("insufficient substream seal buffer capacity")
	}
	c.sendSeq++
	seq := c.sendSeq
	ad := c.sendAD[:c.adLen]
	binary.BigEndian.PutUint64(ad[c.adLen-8:], seq)
	buf := dst[:total]
	binary.BigEndian.PutUint32(buf[0:4], uint32(plainLen+SubstreamTagSize))
	buf[4] = kind
	copy(buf[5:5+len(body)], body)
	return c.send.Encrypt(buf[:4], seq, ad, buf[4:4+plainLen]), nil
}

// UndoSeal rolls back the last SealRecordInPlace sequence number when zero bytes
// of that record were written to the underlying stream before a deadline expired.
func (c *SubstreamCipher) UndoSeal() {
	c.UndoSealN(1)
}

// UndoSealN rolls back the last n SealRecordInPlace sequence numbers when zero
// bytes of a sealed batch were written to the underlying stream.
func (c *SubstreamCipher) UndoSealN(n uint64) {
	if c.sendSeq >= n {
		c.sendSeq -= n
	} else {
		c.sendSeq = 0
	}
}

// OpenInPlace authenticates and decrypts frame in place, returning the record
// kind and body slice aliasing frame. Callers serialize reads on one SubstreamCipher.
func (c *SubstreamCipher) OpenInPlace(frame []byte) (byte, []byte, error) {
	if len(frame) < 1+SubstreamTagSize || len(frame) > wire.MaxPlaintext+SubstreamTagSize {
		return 0, nil, errors.New("invalid substream ciphertext size")
	}
	if time.Since(c.session.created) >= MaxSessionAge {
		return 0, nil, ErrRekey
	}
	c.recvSeq++
	seq := c.recvSeq
	ad := c.recvAD[:c.adLen]
	binary.BigEndian.PutUint64(ad[c.adLen-8:], seq)
	plain, err := c.recv.Decrypt(frame[:0], seq, ad, frame)
	if err != nil {
		return 0, nil, err
	}
	return plain[0], plain[1:], nil
}

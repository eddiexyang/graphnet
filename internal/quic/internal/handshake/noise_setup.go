package handshake

import (
	"context"
	"crypto"
	"crypto/tls"
	"fmt"

	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
	"github.com/eddiexyang/graphnet/internal/quic/internal/qerr"
	"github.com/eddiexyang/graphnet/internal/quic/internal/utils"
	"github.com/eddiexyang/graphnet/internal/quic/internal/wire"
	"github.com/eddiexyang/graphnet/internal/quic/qlogwriter"
)

// NoiseKeys are the traffic secrets a Noise handshake yields, and the suite
// whose AEAD and header protection they key: 1 ChaCha20-Poly1305, 2
// AES-256-GCM, 3 AES-128-GCM. Every derivation uses SHA-256. Early, at the
// server, keys the client's 0-RTT packets; nil when it takes none.
type NoiseKeys struct {
	Suite          uint8
	Client, Server [32]byte
	Early          []byte
}

// NoiseEarly lets a client send 0-RTT packets with its message: the suite
// and secret that key them, and the transport parameters the server stated
// before, which bound what the client sends until the server states them
// again.
type NoiseEarly struct {
	Suite        uint8
	Secret       []byte
	ServerParams []byte
}

// NoiseHandshake runs a handshake whose messages travel in Initial CRYPTO
// frames: the client's message at offset 0, then the server's. The crypto
// data may arrive in parts; complete is false until a whole message is
// there. params are this side's encoded transport parameters, which the
// handshake carries protected; peerParams are the peer's.
type NoiseHandshake interface {
	// ClientMessage returns the client's CRYPTO data, and how to send 0-RTT
	// data with it, or nil. 0-RTT packets carry DATAGRAM frames alone.
	ClientMessage(params []byte) ([]byte, *NoiseEarly, error)
	// ReadServerMessage reads the server's CRYPTO data at the client.
	ReadServerMessage(data []byte) (keys NoiseKeys, peerParams []byte, complete bool, err error)
	// Respond reads the client's CRYPTO data at the server and returns the
	// server's. On an error the server sends nothing.
	Respond(data, params []byte) (reply []byte, keys NoiseKeys, peerParams []byte, complete bool, err error)
}

func noiseCipherSuite(suite uint8) (cipherSuite, error) {
	switch suite {
	case 1:
		return cipherSuite{ID: tls.TLS_CHACHA20_POLY1305_SHA256, Hash: crypto.SHA256, KeyLen: 32, AEAD: aeadChaCha20Poly1305}, nil
	case 2:
		return cipherSuite{ID: tls.TLS_AES_256_GCM_SHA384, Hash: crypto.SHA256, KeyLen: 32, AEAD: aeadAESGCMTLS13}, nil
	case 3:
		return cipherSuite{ID: tls.TLS_AES_128_GCM_SHA256, Hash: crypto.SHA256, KeyLen: 16, AEAD: aeadAESGCMTLS13}, nil
	}
	return cipherSuite{}, fmt.Errorf("unsupported Noise cipher suite %d", suite)
}

// noiseSetup is a CryptoSetup that runs a NoiseHandshake instead of TLS.
// There is no Handshake packet space: 1-RTT keys follow the Initial
// exchange. A server keeps no Initial sealer until the client's message
// verified, so it sends nothing, not even an ACK, to a client it does not
// know.
type noiseSetup struct {
	perspective protocol.Perspective
	handshake   NoiseHandshake
	ourParams   *wire.TransportParameters
	version     protocol.Version
	events      []Event
	received    []byte
	done        bool

	initialSealer   LongHeaderSealer
	initialOpener   LongHeaderOpener
	initialAccepted bool // a server's: the client's message verified
	initialDropped  bool

	aead          *updatableAEAD
	has1RTTSealer bool
	has1RTTOpener bool

	zeroRTTSealer LongHeaderSealer // a client's, until it has 1-RTT keys
	zeroRTTOpener LongHeaderOpener // a server's, until the handshake is confirmed
}

var _ CryptoSetup = &noiseSetup{}

// NewNoiseCryptoSetup returns a CryptoSetup for one connection; connID is
// the client's original destination connection ID.
func NewNoiseCryptoSetup(
	perspective protocol.Perspective,
	connID protocol.ConnectionID,
	tp *wire.TransportParameters,
	h NoiseHandshake,
	rttStats *utils.RTTStats,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
	version protocol.Version,
) CryptoSetup {
	sealer, opener := NewInitialAEAD(connID, perspective, version)
	return &noiseSetup{
		perspective:   perspective,
		handshake:     h,
		ourParams:     tp,
		version:       version,
		initialSealer: sealer,
		initialOpener: opener,
		aead:          newUpdatableAEAD(rttStats, qlogger, logger, version),
	}
}

func (s *noiseSetup) StartHandshake(context.Context) error {
	if s.perspective == protocol.PerspectiveServer {
		return nil
	}
	data, early, err := s.handshake.ClientMessage(s.ourParams.Marshal(protocol.PerspectiveClient))
	if err != nil {
		return err
	}
	s.events = append(s.events, Event{Kind: EventWriteInitialData, Data: data})
	if early == nil {
		return nil
	}
	params := &wire.TransportParameters{}
	if err := params.Unmarshal(early.ServerParams, protocol.PerspectiveServer); err != nil {
		// Remembered parameters that no longer parse only cost 0-RTT.
		return nil
	}
	suite, err := noiseCipherSuite(early.Suite)
	if err != nil {
		return err
	}
	s.zeroRTTSealer = newLongHeaderSealer(createAEAD(suite, early.Secret, s.version), newHeaderProtector(suite, early.Secret, true, s.version))
	s.events = append(s.events, Event{Kind: EventRestoredTransportParameters, TransportParameters: params})
	return nil
}

func (s *noiseSetup) HandleMessage(data []byte, level protocol.EncryptionLevel) error {
	if level != protocol.EncryptionInitial || s.done {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "unexpected CRYPTO data"}
	}
	s.received = append(s.received, data...)
	var reply, peerParams []byte
	var keys NoiseKeys
	var complete bool
	var err error
	if s.perspective == protocol.PerspectiveClient {
		keys, peerParams, complete, err = s.handshake.ReadServerMessage(s.received)
	} else {
		reply, keys, peerParams, complete, err = s.handshake.Respond(s.received, s.ourParams.Marshal(protocol.PerspectiveServer))
	}
	if err != nil {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionRefused, ErrorMessage: err.Error()}
	}
	if !complete {
		return nil
	}
	s.done = true
	params := &wire.TransportParameters{}
	if err := params.Unmarshal(peerParams, s.perspective.Opposite()); err != nil {
		return &qerr.TransportError{ErrorCode: qerr.TransportParameterError, ErrorMessage: err.Error()}
	}
	suite, err := noiseCipherSuite(keys.Suite)
	if err != nil {
		return err
	}
	send, receive := keys.Client, keys.Server
	if s.perspective == protocol.PerspectiveServer {
		send, receive = keys.Server, keys.Client
		s.initialAccepted = true
	}
	s.aead.SetReadKey(suite, receive[:])
	s.aead.SetWriteKey(suite, send[:])
	s.has1RTTOpener, s.has1RTTSealer = true, true
	// The client sends 1-RTT from now on; its 0-RTT data in flight was
	// datagrams, which are not sent again.
	s.zeroRTTSealer = nil
	s.events = append(s.events, Event{Kind: EventReceivedTransportParameters, TransportParameters: params})
	if reply != nil {
		s.events = append(s.events, Event{Kind: EventWriteInitialData, Data: reply})
	}
	if keys.Early != nil && s.perspective == protocol.PerspectiveServer {
		s.zeroRTTOpener = newLongHeaderOpener(createAEAD(suite, keys.Early, s.version), newHeaderProtector(suite, keys.Early, true, s.version))
		s.events = append(s.events, Event{Kind: EventReceived0RTTReadKeys})
	}
	s.events = append(s.events, Event{Kind: EventReceived1RTTReadKeys})
	if s.perspective == protocol.PerspectiveClient {
		// A server completes when the client's first 1-RTT packet shows the
		// client read its message.
		s.events = append(s.events, Event{Kind: EventHandshakeComplete})
	}
	return nil
}

func (s *noiseSetup) NextEvent() Event {
	if len(s.events) == 0 {
		return Event{Kind: EventNoEvent}
	}
	ev := s.events[0]
	s.events = s.events[1:]
	return ev
}

func (s *noiseSetup) Close() error                             { return nil }
func (s *noiseSetup) ChangeConnectionID(protocol.ConnectionID) {}
func (s *noiseSetup) GetSessionTicket() ([]byte, error)        { return nil, nil }
func (s *noiseSetup) ConnectionState() ConnectionState         { return ConnectionState{} }

// SetHandshakeConfirmed drops a server's 0-RTT keys: the client sends 1-RTT
// once it read the server's message, which confirms the handshake.
func (s *noiseSetup) SetHandshakeConfirmed() { s.zeroRTTOpener = nil }

func (s *noiseSetup) SetLargest1RTTAcked(pn protocol.PacketNumber) error {
	return s.aead.SetLargestAcked(pn)
}

func (s *noiseSetup) DiscardInitialKeys() {
	s.initialDropped = true
	s.initialSealer, s.initialOpener = nil, nil
}

func (s *noiseSetup) GetInitialSealer() (LongHeaderSealer, error) {
	if s.initialDropped {
		return nil, ErrKeysDropped
	}
	if s.perspective == protocol.PerspectiveServer && !s.initialAccepted {
		return nil, ErrKeysNotYetAvailable
	}
	return s.initialSealer, nil
}

func (s *noiseSetup) GetInitialOpener() (LongHeaderOpener, error) {
	if s.initialDropped {
		return nil, ErrKeysDropped
	}
	return s.initialOpener, nil
}

func (s *noiseSetup) GetHandshakeSealer() (LongHeaderSealer, error) { return nil, ErrKeysDropped }
func (s *noiseSetup) GetHandshakeOpener() (LongHeaderOpener, error) { return nil, ErrKeysDropped }

func (s *noiseSetup) Get0RTTSealer() (LongHeaderSealer, error) {
	if s.zeroRTTSealer == nil {
		return nil, ErrKeysDropped
	}
	return s.zeroRTTSealer, nil
}

// Get0RTTOpener keeps a server's 0-RTT packets that arrive before the
// client's message is read, as undecryptable for now.
func (s *noiseSetup) Get0RTTOpener() (LongHeaderOpener, error) {
	if s.zeroRTTOpener != nil {
		return s.zeroRTTOpener, nil
	}
	if s.perspective == protocol.PerspectiveServer && !s.done && !s.initialDropped {
		return nil, ErrKeysNotYetAvailable
	}
	return nil, ErrKeysDropped
}

func (s *noiseSetup) Get1RTTSealer() (ShortHeaderSealer, error) {
	if !s.has1RTTSealer {
		return nil, ErrKeysNotYetAvailable
	}
	return s.aead, nil
}

func (s *noiseSetup) Get1RTTOpener() (ShortHeaderOpener, error) {
	if !s.has1RTTOpener {
		return nil, ErrKeysNotYetAvailable
	}
	return s.aead, nil
}

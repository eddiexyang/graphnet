package wire

const (
	// MaxIPPacket is the largest IP packet a network carries, which is also the
	// largest network MTU.
	MaxIPPacket = 9000
	// MaxPlaintext bounds one Link message before encryption: an overlay frame
	// of the largest IP packet plus the Link message framing.
	MaxPlaintext = 9083
	// MaxMessage bounds one carrier message: an encrypted Link message, a
	// handshake message, or carrier metadata.
	MaxMessage = 16384
)

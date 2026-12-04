package wire

// Carrier message kinds: the first byte of every message a Link sends on a
// carrier connection. They are at least CarrierMinKind, so a datagram carrier
// never mistakes one for STUN, whose first byte is 0 or 1.
const (
	CarrierMinKind = 0x40
	// CarrierHello is [kind][Noise message 1].
	CarrierHello = 0x41
	// CarrierReply is [kind][Noise message 2].
	CarrierReply = 0x42
	// CarrierData is [kind][sequence 4][ciphertext and tag]: one encrypted
	// Link message.
	CarrierData = 0x45
)

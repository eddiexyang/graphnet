package carrier

import quic "github.com/eddiexyang/graphnet/internal/quic"

const (
	DefaultQUICInitialStreamWindow uint64 = 64 << 10
	DefaultQUICMaxStreamWindow     uint64 = 6 << 20
	DefaultQUICMaxConnectionWindow uint64 = 16 << 20
)

// QUICOptions configures flow-control windows for a QUICHub.
type QUICOptions struct {
	InitialStreamReceiveWindow     uint64
	MaxStreamReceiveWindow         uint64
	InitialConnectionReceiveWindow uint64
	MaxConnectionReceiveWindow     uint64
	StreamReceiveBudget            *quic.StreamReceiveBudget
}

func (o QUICOptions) normalize() QUICOptions {
	if o.MaxStreamReceiveWindow == 0 {
		o.MaxStreamReceiveWindow = DefaultQUICMaxStreamWindow
	}
	if o.MaxConnectionReceiveWindow == 0 {
		o.MaxConnectionReceiveWindow = DefaultQUICMaxConnectionWindow
	}
	if o.MaxConnectionReceiveWindow < o.MaxStreamReceiveWindow {
		o.MaxConnectionReceiveWindow = o.MaxStreamReceiveWindow
	}
	if o.InitialStreamReceiveWindow == 0 {
		o.InitialStreamReceiveWindow = DefaultQUICInitialStreamWindow
	}
	if o.InitialStreamReceiveWindow > o.MaxStreamReceiveWindow {
		o.InitialStreamReceiveWindow = o.MaxStreamReceiveWindow
	}
	if o.InitialConnectionReceiveWindow == 0 {
		o.InitialConnectionReceiveWindow = o.MaxConnectionReceiveWindow
	}
	if o.InitialConnectionReceiveWindow > o.MaxConnectionReceiveWindow {
		o.InitialConnectionReceiveWindow = o.MaxConnectionReceiveWindow
	}
	return o
}

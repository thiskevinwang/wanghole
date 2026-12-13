package tun

import (
	"context"
	"io"
	"net/netip"
	"sync"
)

// MemTUN is an in-memory L3 virtual TUN device for rootless (--userspace) operation and testing.
type MemTUN struct {
	name       string
	mtu        int
	selfVIP    netip.Addr
	autoICMP   bool
	outboundCh chan []byte // Read() pulls from outboundCh to send over the mesh
	inboundCh  chan []byte // Write() delivers mesh packets into inboundCh
	closed     chan struct{}
	once       sync.Once
}

func NewMemTUN(name string, selfVIP netip.Addr, autoICMP bool) *MemTUN {
	if name == "" {
		name = "userspace0"
	}
	return &MemTUN{
		name:       name,
		mtu:        DefaultMTU,
		selfVIP:    selfVIP,
		autoICMP:   autoICMP,
		outboundCh: make(chan []byte, 256),
		inboundCh:  make(chan []byte, 256),
		closed:     make(chan struct{}),
	}
}

func (m *MemTUN) Name() string { return m.name }
func (m *MemTUN) MTU() int     { return m.mtu }

func (m *MemTUN) Read(buf []byte) (int, error) {
	select {
	case <-m.closed:
		return 0, io.EOF
	case pkt := <-m.outboundCh:
		n := copy(buf, pkt)
		return n, nil
	}
}

func (m *MemTUN) Write(pkt []byte) (int, error) {
	select {
	case <-m.closed:
		return 0, io.ErrClosedPipe
	default:
	}

	if m.autoICMP {
		if reply, ok := BuildICMPEchoReply(pkt, m.selfVIP); ok {
			select {
			case m.outboundCh <- reply:
			default:
			}
		}
	}

	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case m.inboundCh <- cp:
	default:
		// Drop oldest unread packet if no local consumer is draining inboundCh.
		select {
		case <-m.inboundCh:
		default:
		}
		select {
		case m.inboundCh <- cp:
		default:
		}
	}
	return len(pkt), nil
}

// InjectOutbound queues a raw IP packet to be encrypted and transmitted across the mesh.
func (m *MemTUN) InjectOutbound(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-m.closed:
		return io.ErrClosedPipe
	case m.outboundCh <- cp:
		return nil
	}
}

// ReadInbound waits for the next raw IP packet delivered to this node from the mesh.
func (m *MemTUN) ReadInbound(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.closed:
		return nil, io.EOF
	case pkt := <-m.inboundCh:
		return pkt, nil
	}
}

func (m *MemTUN) Close() error {
	m.once.Do(func() {
		close(m.closed)
	})
	return nil
}

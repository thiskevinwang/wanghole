package tun

import (
	"encoding/binary"
	"net/netip"
)

const DefaultMTU = 1380

// Device represents an L3 IP packet interface (OS utun/tun or in-memory virtual TUN).
type Device interface {
	Name() string
	MTU() int
	Read(buf []byte) (int, error)
	Write(pkt []byte) (int, error)
	Close() error
}

// ParseIPv4Addrs extracts source and destination IPv4 addresses from a raw IP packet.
func ParseIPv4Addrs(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return netip.Addr{}, netip.Addr{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return netip.Addr{}, netip.Addr{}, false
	}
	var s, d [4]byte
	copy(s[:], pkt[12:16])
	copy(d[:], pkt[16:20])
	return netip.AddrFrom4(s), netip.AddrFrom4(d), true
}

// BuildICMPEchoRequest constructs a valid IPv4 ICMP Echo Request packet.
func BuildICMPEchoRequest(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	icmpLen := 8 + len(payload)
	totalLen := 20 + icmpLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 1  // Protocol = ICMP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	icmp := pkt[20:]
	icmp[0] = 8 // Echo Request
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], ipv4Checksum(icmp))
	return pkt
}

// BuildICMPEchoReply turns an IPv4 ICMP Echo Request addressed to selfVIP into an Echo Reply.
func BuildICMPEchoReply(pkt []byte, selfVIP netip.Addr) ([]byte, bool) {
	src, dst, ok := ParseIPv4Addrs(pkt)
	if !ok || (selfVIP.IsValid() && dst != selfVIP) {
		return nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if pkt[9] != 1 || len(pkt) < ihl+8 {
		return nil, false
	}
	icmp := pkt[ihl:]
	if icmp[0] != 8 || icmp[1] != 0 {
		return nil, false
	}

	reply := make([]byte, len(pkt))
	copy(reply, pkt)

	// Swap src and dst IPv4 addresses and recompute IPv4 header checksum.
	s4 := src.As4()
	d4 := dst.As4()
	copy(reply[12:16], d4[:])
	copy(reply[16:20], s4[:])
	reply[8] = 64
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], ipv4Checksum(reply[:ihl]))

	// Convert ICMP Echo Request (8) -> Echo Reply (0) and recompute ICMP checksum.
	repICMP := reply[ihl:]
	repICMP[0] = 0
	repICMP[2], repICMP[3] = 0, 0
	binary.BigEndian.PutUint16(repICMP[2:4], ipv4Checksum(repICMP))
	return reply, true
}

func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

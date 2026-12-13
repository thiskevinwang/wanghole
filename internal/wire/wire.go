package wire

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/thiskevinwang/wanghole/internal/types"
)

const (
	TypeHandshakeInit byte = 0x01
	TypeHandshakeResp byte = 0x02
	TypeData          byte = 0x03
	TypeDiscoPing     byte = 0x04
	TypeDiscoPong     byte = 0x05
	TypeCallMeMaybe   byte = 0x06
	TypeSTUNReq       byte = 0x07
	TypeSTUNResp      byte = 0x08
)

const (
	InnerIPPacket  byte = 0x01
	InnerKeepalive byte = 0x02
	InnerEchoReq   byte = 0x03
	InnerEchoResp  byte = 0x04
)

var stunMagic = [8]byte{'W', 'H', 'S', 'T', 'U', 'N', '0', '1'}

type TxID [12]byte

func EncodeHandshakeInit(body []byte) []byte {
	out := make([]byte, 1+len(body))
	out[0] = TypeHandshakeInit
	copy(out[1:], body)
	return out
}

func EncodeHandshakeResp(body []byte) []byte {
	out := make([]byte, 1+len(body))
	out[0] = TypeHandshakeResp
	copy(out[1:], body)
	return out
}

func EncodeData(receiverIdx uint32, counter uint64, ciphertext []byte) []byte {
	out := make([]byte, 1+4+8+len(ciphertext))
	out[0] = TypeData
	binary.LittleEndian.PutUint32(out[1:5], receiverIdx)
	binary.LittleEndian.PutUint64(out[5:13], counter)
	copy(out[13:], ciphertext)
	return out
}

func DecodeData(pkt []byte) (receiverIdx uint32, counter uint64, ciphertext []byte, err error) {
	if len(pkt) < 13 || pkt[0] != TypeData {
		return 0, 0, nil, errors.New("short or invalid data packet")
	}
	receiverIdx = binary.LittleEndian.Uint32(pkt[1:5])
	counter = binary.LittleEndian.Uint64(pkt[5:13])
	return receiverIdx, counter, pkt[13:], nil
}

func WrapInner(kind byte, payload []byte) []byte {
	out := make([]byte, 1+len(payload))
	out[0] = kind
	copy(out[1:], payload)
	return out
}

func UnwrapInner(buf []byte) (kind byte, payload []byte, err error) {
	if len(buf) < 1 {
		return 0, nil, errors.New("empty inner payload")
	}
	return buf[0], buf[1:], nil
}

func EncodeEcho(kind byte, seq uint32, sentNano int64) []byte {
	var out [13]byte
	out[0] = kind
	binary.LittleEndian.PutUint32(out[1:5], seq)
	binary.LittleEndian.PutUint64(out[5:13], uint64(sentNano))
	return out[:]
}

func DecodeEcho(payload []byte) (seq uint32, sentNano int64, err error) {
	if len(payload) != 12 {
		return 0, 0, errors.New("invalid echo payload size")
	}
	seq = binary.LittleEndian.Uint32(payload[0:4])
	sentNano = int64(binary.LittleEndian.Uint64(payload[4:12]))
	return seq, sentNano, nil
}

type DiscoPing struct {
	TxID      TxID
	Sender    types.PublicKey
	Target    types.PublicKey
	Timestamp int64
}

func EncodeDiscoPing(p DiscoPing, sign func([]byte) []byte) []byte {
	const unsignedLen = 1 + 12 + 32 + 32 + 8
	out := make([]byte, unsignedLen+ed25519.SignatureSize)
	out[0] = TypeDiscoPing
	copy(out[1:13], p.TxID[:])
	copy(out[13:45], p.Sender[:])
	copy(out[45:77], p.Target[:])
	binary.LittleEndian.PutUint64(out[77:85], uint64(p.Timestamp))
	sig := sign(out[:unsignedLen])
	copy(out[unsignedLen:], sig)
	return out
}

func DecodeDiscoPing(pkt []byte, verify func(sender types.PublicKey, msg, sig []byte) bool) (DiscoPing, error) {
	const unsignedLen = 1 + 12 + 32 + 32 + 8
	var p DiscoPing
	if len(pkt) != unsignedLen+ed25519.SignatureSize || pkt[0] != TypeDiscoPing {
		return p, errors.New("invalid disco ping packet")
	}
	copy(p.TxID[:], pkt[1:13])
	copy(p.Sender[:], pkt[13:45])
	copy(p.Target[:], pkt[45:77])
	p.Timestamp = int64(binary.LittleEndian.Uint64(pkt[77:85]))
	if verify != nil && !verify(p.Sender, pkt[:unsignedLen], pkt[unsignedLen:]) {
		return p, errors.New("disco ping signature failed")
	}
	return p, nil
}

type DiscoPong struct {
	TxID     TxID
	Sender   types.PublicKey
	Target   types.PublicKey
	Observed netip.AddrPort
}

func EncodeDiscoPong(p DiscoPong, sign func([]byte) []byte) ([]byte, error) {
	addrBytes, err := p.Observed.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(addrBytes) > 255 {
		return nil, errors.New("observed address too long")
	}
	unsignedLen := 1 + 12 + 32 + 32 + 1 + len(addrBytes)
	out := make([]byte, unsignedLen+ed25519.SignatureSize)
	out[0] = TypeDiscoPong
	copy(out[1:13], p.TxID[:])
	copy(out[13:45], p.Sender[:])
	copy(out[45:77], p.Target[:])
	out[77] = byte(len(addrBytes))
	copy(out[78:unsignedLen], addrBytes)
	sig := sign(out[:unsignedLen])
	copy(out[unsignedLen:], sig)
	return out, nil
}

func DecodeDiscoPong(pkt []byte, verify func(sender types.PublicKey, msg, sig []byte) bool) (DiscoPong, error) {
	var p DiscoPong
	if len(pkt) < 1+12+32+32+1+ed25519.SignatureSize || pkt[0] != TypeDiscoPong {
		return p, errors.New("short or invalid disco pong")
	}
	addrLen := int(pkt[77])
	unsignedLen := 78 + addrLen
	if len(pkt) != unsignedLen+ed25519.SignatureSize {
		return p, errors.New("invalid disco pong length")
	}
	copy(p.TxID[:], pkt[1:13])
	copy(p.Sender[:], pkt[13:45])
	copy(p.Target[:], pkt[45:77])
	if addrLen > 0 {
		if err := p.Observed.UnmarshalBinary(pkt[78:unsignedLen]); err != nil {
			return p, fmt.Errorf("decode observed addr: %w", err)
		}
	}
	if verify != nil && !verify(p.Sender, pkt[:unsignedLen], pkt[unsignedLen:]) {
		return p, errors.New("disco pong signature failed")
	}
	return p, nil
}

type CallMeMaybe struct {
	Sender    types.PublicKey
	Timestamp int64
	Endpoints []netip.AddrPort
}

func EncodeCallMeMaybe(c CallMeMaybe, sign func([]byte) []byte) ([]byte, error) {
	if len(c.Endpoints) > 32 {
		c.Endpoints = c.Endpoints[:32]
	}
	buf := make([]byte, 1+32+8+1, 256)
	buf[0] = TypeCallMeMaybe
	copy(buf[1:33], c.Sender[:])
	binary.LittleEndian.PutUint64(buf[33:41], uint64(c.Timestamp))
	buf[41] = byte(len(c.Endpoints))
	for _, ep := range c.Endpoints {
		ab, err := ep.MarshalBinary()
		if err != nil {
			return nil, err
		}
		buf = append(buf, byte(len(ab)))
		buf = append(buf, ab...)
	}
	unsignedLen := len(buf)
	sig := sign(buf[:unsignedLen])
	buf = append(buf, sig...)
	return buf, nil
}

func DecodeCallMeMaybe(pkt []byte, verify func(sender types.PublicKey, msg, sig []byte) bool) (CallMeMaybe, error) {
	var c CallMeMaybe
	if len(pkt) < 42+ed25519.SignatureSize || pkt[0] != TypeCallMeMaybe {
		return c, errors.New("short or invalid call-me-maybe")
	}
	unsignedLen := len(pkt) - ed25519.SignatureSize
	copy(c.Sender[:], pkt[1:33])
	c.Timestamp = int64(binary.LittleEndian.Uint64(pkt[33:41]))
	count := int(pkt[41])
	off := 42
	for range count {
		if off >= unsignedLen {
			return c, errors.New("truncated call-me-maybe endpoints")
		}
		al := int(pkt[off])
		off++
		if off+al > unsignedLen {
			return c, errors.New("truncated call-me-maybe endpoint bytes")
		}
		var ep netip.AddrPort
		if err := ep.UnmarshalBinary(pkt[off : off+al]); err != nil {
			return c, err
		}
		c.Endpoints = append(c.Endpoints, ep)
		off += al
	}
	if off != unsignedLen {
		return c, errors.New("trailing bytes in call-me-maybe")
	}
	if verify != nil && !verify(c.Sender, pkt[:unsignedLen], pkt[unsignedLen:]) {
		return c, errors.New("call-me-maybe signature failed")
	}
	return c, nil
}

func EncodeSTUNReq(tx TxID) []byte {
	var out [21]byte
	out[0] = TypeSTUNReq
	copy(out[1:9], stunMagic[:])
	copy(out[9:21], tx[:])
	return out[:]
}

func DecodeSTUNReq(pkt []byte) (TxID, error) {
	var tx TxID
	if len(pkt) != 21 || pkt[0] != TypeSTUNReq {
		return tx, errors.New("invalid stun req")
	}
	for i := range 8 {
		if pkt[1+i] != stunMagic[i] {
			return tx, errors.New("invalid stun magic")
		}
	}
	copy(tx[:], pkt[9:21])
	return tx, nil
}

func EncodeSTUNResp(tx TxID, observed netip.AddrPort) ([]byte, error) {
	ab, err := observed.MarshalBinary()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 21+len(ab))
	out[0] = TypeSTUNResp
	copy(out[1:9], stunMagic[:])
	copy(out[9:21], tx[:])
	copy(out[21:], ab)
	return out, nil
}

func DecodeSTUNResp(pkt []byte) (TxID, netip.AddrPort, error) {
	var tx TxID
	var ap netip.AddrPort
	if len(pkt) < 22 || pkt[0] != TypeSTUNResp {
		return tx, ap, errors.New("invalid stun resp")
	}
	for i := range 8 {
		if pkt[1+i] != stunMagic[i] {
			return tx, ap, errors.New("invalid stun magic")
		}
	}
	copy(tx[:], pkt[9:21])
	if err := ap.UnmarshalBinary(pkt[21:]); err != nil {
		return tx, ap, err
	}
	return tx, ap, nil
}

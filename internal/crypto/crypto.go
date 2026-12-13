package crypto

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thiskevinwang/wanghole/internal/types"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	MaxAuthSkew       = 5 * time.Minute
	RekeyAfterTime    = 3 * time.Minute
	SessionExpireTime = 6 * time.Minute
)

// Identity holds a node's persistent X25519 key-agreement keypair and Ed25519 signing keypair.
type Identity struct {
	PrivateKey  types.PrivateKey
	PublicKey   types.PublicKey
	SigningPriv ed25519.PrivateKey
	SigningPub  types.SigningPublicKey
	ecdhPriv    *ecdh.PrivateKey
}

type persistedIdentity struct {
	PrivateKey  types.PrivateKey       `json:"private_key"`
	PublicKey   types.PublicKey        `json:"public_key"`
	SigningPriv string                 `json:"signing_private_key"`
	SigningPub  types.SigningPublicKey `json:"signing_public_key"`
}

func GenerateIdentity() (*Identity, error) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	id := &Identity{
		SigningPriv: edPriv,
		ecdhPriv:    priv,
	}
	copy(id.PrivateKey[:], priv.Bytes())
	copy(id.PublicKey[:], priv.PublicKey().Bytes())
	copy(id.SigningPub[:], edPub)
	return id, nil
}

func LoadOrCreateIdentity(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var p persistedIdentity
		if err := json.Unmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("parse identity %s: %w", path, err)
		}
		priv, err := ecdh.X25519().NewPrivateKey(p.PrivateKey[:])
		if err != nil {
			return nil, fmt.Errorf("load x25519 key: %w", err)
		}
		edPrivBytes, err := hex.DecodeString(p.SigningPriv)
		if err != nil || len(edPrivBytes) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid ed25519 private key in %s", path)
		}
		id := &Identity{
			PrivateKey:  p.PrivateKey,
			PublicKey:   p.PublicKey,
			SigningPriv: ed25519.PrivateKey(edPrivBytes),
			SigningPub:  p.SigningPub,
			ecdhPriv:    priv,
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	id, err := GenerateIdentity()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	p := persistedIdentity{
		PrivateKey:  id.PrivateKey,
		PublicKey:   id.PublicKey,
		SigningPriv: hex.EncodeToString(id.SigningPriv),
		SigningPub:  id.SigningPub,
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return id, nil
}

func (id *Identity) Sign(msg []byte) []byte {
	return ed25519.Sign(id.SigningPriv, msg)
}

func VerifySignature(pub types.SigningPublicKey, msg, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub[:]), msg, sig)
}

func (id *Identity) SignAuth(purpose string) types.SignedAuth {
	ts := time.Now().Unix()
	msg := authMessage(id.PublicKey, id.SigningPub, ts, purpose)
	sig := ed25519.Sign(id.SigningPriv, msg)
	return types.SignedAuth{
		PublicKey:  id.PublicKey,
		SigningKey: id.SigningPub,
		Timestamp:  ts,
		Purpose:    purpose,
		Signature:  hex.EncodeToString(sig),
	}
}

func VerifySignedAuth(auth types.SignedAuth, expectedPurpose string, now time.Time) error {
	if auth.PublicKey.IsZero() || auth.SigningKey.IsZero() {
		return errors.New("missing public or signing key")
	}
	if auth.Purpose != expectedPurpose {
		return fmt.Errorf("unexpected auth purpose %q, want %q", auth.Purpose, expectedPurpose)
	}
	ts := time.Unix(auth.Timestamp, 0)
	skew := now.Sub(ts)
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxAuthSkew {
		return fmt.Errorf("auth timestamp skew %s exceeds %s", skew, MaxAuthSkew)
	}
	sig, err := hex.DecodeString(auth.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature hex: %w", err)
	}
	msg := authMessage(auth.PublicKey, auth.SigningKey, auth.Timestamp, auth.Purpose)
	if !VerifySignature(auth.SigningKey, msg, sig) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

func authMessage(pub types.PublicKey, signPub types.SigningPublicKey, ts int64, purpose string) []byte {
	return fmt.Appendf(nil, "wanghole-auth-v1:%s:%s:%d:%s", pub.Hex(), signPub.Hex(), ts, purpose)
}

// ReplayWindow implements a 64-packet sliding anti-replay window.
type ReplayWindow struct {
	mu     sync.Mutex
	maxSeq uint64
	bitmap uint64
	init   bool
}

func (w *ReplayWindow) Accept(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.init {
		w.init = true
		w.maxSeq = seq
		w.bitmap = 1
		return true
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxSeq = seq
		return true
	}
	diff := w.maxSeq - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if w.bitmap&mask != 0 {
		return false
	}
	w.bitmap |= mask
	return true
}

// Session represents an established directional AEAD keypair with a specific peer.
type Session struct {
	Peer        types.PublicKey
	LocalIndex  uint32
	RemoteIndex uint32
	CreatedAt   time.Time

	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD
	sendSeq  atomic.Uint64
	replay   ReplayWindow
}

func (s *Session) NeedsRekey(now time.Time) bool {
	return now.Sub(s.CreatedAt) >= RekeyAfterTime
}

func (s *Session) Expired(now time.Time) bool {
	return now.Sub(s.CreatedAt) >= SessionExpireTime
}

func (s *Session) Seal(plaintext []byte) (remoteIdx uint32, counter uint64, ciphertext []byte) {
	counter = s.sendSeq.Add(1)
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)

	var aad [12]byte
	binary.LittleEndian.PutUint32(aad[0:4], s.RemoteIndex)
	binary.LittleEndian.PutUint64(aad[4:12], counter)

	ct := s.sendAEAD.Seal(nil, nonce[:], plaintext, aad[:])
	return s.RemoteIndex, counter, ct
}

func (s *Session) Open(localIdx uint32, counter uint64, ciphertext []byte) ([]byte, error) {
	if localIdx != s.LocalIndex {
		return nil, errors.New("session index mismatch")
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)

	var aad [12]byte
	binary.LittleEndian.PutUint32(aad[0:4], localIdx)
	binary.LittleEndian.PutUint64(aad[4:12], counter)

	pt, err := s.recvAEAD.Open(nil, nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, err
	}
	if !s.replay.Accept(counter) {
		return nil, errors.New("replayed or out-of-window packet")
	}
	return pt, nil
}

type pendingHandshake struct {
	peer       types.PublicKey
	peerECDH   *ecdh.PublicKey
	localIndex uint32
	ephPriv    *ecdh.PrivateKey
	ephPub     [32]byte
	ssStatic   []byte
	ssES       []byte
	createdAt  time.Time
}

// PeerAuthorizeFunc checks whether a given peer public key is permitted in the current NetMap.
type PeerAuthorizeFunc func(pub types.PublicKey) bool

// Engine manages Noise-IK-style handshakes and active transport sessions across all peers.
type Engine struct {
	id        *Identity
	authorize PeerAuthorizeFunc

	mu           sync.RWMutex
	byIndex      map[uint32]*Session
	currentByPub map[types.PublicKey]*Session
	prevByPub    map[types.PublicKey]*Session
	pendingByIdx map[uint32]*pendingHandshake
	lastInitNano map[types.PublicKey]int64
}

func NewEngine(id *Identity, authorize PeerAuthorizeFunc) *Engine {
	return &Engine{
		id:           id,
		authorize:    authorize,
		byIndex:      make(map[uint32]*Session),
		currentByPub: make(map[types.PublicKey]*Session),
		prevByPub:    make(map[types.PublicKey]*Session),
		pendingByIdx: make(map[uint32]*pendingHandshake),
		lastInitNano: make(map[types.PublicKey]int64),
	}
}

func (e *Engine) ActiveSession(peer types.PublicKey) *Session {
	e.mu.RLock()
	s := e.currentByPub[peer]
	e.mu.RUnlock()
	if s != nil && s.Expired(time.Now()) {
		return nil
	}
	return s
}

func (e *Engine) SessionByIndex(idx uint32) *Session {
	e.mu.RLock()
	s := e.byIndex[idx]
	e.mu.RUnlock()
	if s != nil && s.Expired(time.Now()) {
		return nil
	}
	return s
}

func (e *Engine) allocIndexLocked() (uint32, error) {
	for range 16 {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		idx := binary.LittleEndian.Uint32(b[:])
		if idx == 0 {
			continue
		}
		if _, exists := e.byIndex[idx]; exists {
			continue
		}
		if _, exists := e.pendingByIdx[idx]; exists {
			continue
		}
		return idx, nil
	}
	return 0, errors.New("failed to allocate unique session index")
}

// CreateHandshakeInit builds an authenticated ephemeral-static handshake init payload (124 bytes: epk_A || AEAD).
func (e *Engine) CreateHandshakeInit(peerPub types.PublicKey) ([]byte, error) {
	peerECDH, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return nil, fmt.Errorf("invalid peer x25519 key: %w", err)
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var ephPub [32]byte
	copy(ephPub[:], ephPriv.PublicKey().Bytes())

	ssStatic, err := e.id.ecdhPriv.ECDH(peerECDH)
	if err != nil {
		return nil, err
	}
	ssES, err := ephPriv.ECDH(peerECDH)
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	localIdx, err := e.allocIndexLocked()
	if err != nil {
		e.mu.Unlock()
		return nil, err
	}
	e.pendingByIdx[localIdx] = &pendingHandshake{
		peer:       peerPub,
		peerECDH:   peerECDH,
		localIndex: localIdx,
		ephPriv:    ephPriv,
		ephPub:     ephPub,
		ssStatic:   ssStatic,
		ssES:       ssES,
		createdAt:  time.Now(),
	}
	e.gcPendingLocked()
	e.mu.Unlock()

	tsNano := time.Now().UnixNano()
	proof := computeStaticProof(ssStatic, ephPub, peerPub, localIdx, tsNano)

	// Plaintext: initiatorPub(32) || senderIdx(4) || tsNano(8) || staticProof(32) = 76 bytes
	var plain [76]byte
	copy(plain[0:32], e.id.PublicKey[:])
	binary.LittleEndian.PutUint32(plain[32:36], localIdx)
	binary.LittleEndian.PutUint64(plain[36:44], uint64(tsNano))
	copy(plain[44:76], proof[:])

	initKey, err := deriveInitKey(ssES, ephPub, peerPub)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(initKey)
	if err != nil {
		return nil, err
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	aad := initAAD(ephPub, peerPub)
	ct := aead.Seal(nil, zeroNonce[:], plain[:], aad)

	out := make([]byte, 32+len(ct))
	copy(out[0:32], ephPub[:])
	copy(out[32:], ct)
	return out, nil
}

// HandleHandshakeInit validates an incoming HandshakeInit, installs the responder session,
// and returns (initiatorPub, handshakeRespBody, error).
func (e *Engine) HandleHandshakeInit(body []byte) (types.PublicKey, []byte, error) {
	var zeroPub types.PublicKey
	if len(body) != 32+76+chacha20poly1305.Overhead {
		return zeroPub, nil, fmt.Errorf("invalid handshake init size %d", len(body))
	}
	var peerEphBytes [32]byte
	copy(peerEphBytes[:], body[0:32])
	ct := body[32:]

	peerEph, err := ecdh.X25519().NewPublicKey(peerEphBytes[:])
	if err != nil {
		return zeroPub, nil, err
	}
	ssES, err := e.id.ecdhPriv.ECDH(peerEph)
	if err != nil {
		return zeroPub, nil, err
	}

	initKey, err := deriveInitKey(ssES, peerEphBytes, e.id.PublicKey)
	if err != nil {
		return zeroPub, nil, err
	}
	aead, err := chacha20poly1305.New(initKey)
	if err != nil {
		return zeroPub, nil, err
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	aad := initAAD(peerEphBytes, e.id.PublicKey)
	plain, err := aead.Open(nil, zeroNonce[:], ct, aad)
	if err != nil {
		return zeroPub, nil, errors.New("decrypt handshake init failed")
	}

	var peerPub types.PublicKey
	copy(peerPub[:], plain[0:32])
	if peerPub == e.id.PublicKey {
		return zeroPub, nil, errors.New("rejecting self handshake")
	}
	if e.authorize != nil && !e.authorize(peerPub) {
		return zeroPub, nil, fmt.Errorf("unauthorized peer %s", peerPub.Short())
	}

	peerIdx := binary.LittleEndian.Uint32(plain[32:36])
	tsNano := int64(binary.LittleEndian.Uint64(plain[36:44]))
	gotProof := plain[44:76]

	skew := time.Since(time.Unix(0, tsNano))
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxAuthSkew {
		return zeroPub, nil, errors.New("handshake timestamp outside window")
	}

	peerStatic, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return zeroPub, nil, err
	}
	ssStatic, err := e.id.ecdhPriv.ECDH(peerStatic)
	if err != nil {
		return zeroPub, nil, err
	}
	wantProof := computeStaticProof(ssStatic, peerEphBytes, e.id.PublicKey, peerIdx, tsNano)
	if !hmac.Equal(gotProof, wantProof[:]) {
		return zeroPub, nil, errors.New("invalid static proof")
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return zeroPub, nil, err
	}
	var localEphBytes [32]byte
	copy(localEphBytes[:], ephPriv.PublicKey().Bytes())

	ssSE, err := ephPriv.ECDH(peerStatic)
	if err != nil {
		return zeroPub, nil, err
	}
	ssEE, err := ephPriv.ECDH(peerEph)
	if err != nil {
		return zeroPub, nil, err
	}

	e.mu.Lock()
	if last, ok := e.lastInitNano[peerPub]; ok && tsNano <= last {
		e.mu.Unlock()
		return zeroPub, nil, errors.New("replayed handshake init timestamp")
	}
	localIdx, err := e.allocIndexLocked()
	if err != nil {
		e.mu.Unlock()
		return zeroPub, nil, err
	}
	respKey, initToRespKey, respToInitKey, err := deriveSessionKeys(ssStatic, ssES, ssSE, ssEE, peerEphBytes, localEphBytes, peerIdx, localIdx)
	if err != nil {
		e.mu.Unlock()
		return zeroPub, nil, err
	}
	sendAEAD, err := chacha20poly1305.New(respToInitKey)
	if err != nil {
		e.mu.Unlock()
		return zeroPub, nil, err
	}
	recvAEAD, err := chacha20poly1305.New(initToRespKey)
	if err != nil {
		e.mu.Unlock()
		return zeroPub, nil, err
	}

	sess := &Session{
		Peer:        peerPub,
		LocalIndex:  localIdx,
		RemoteIndex: peerIdx,
		CreatedAt:   time.Now(),
		sendAEAD:    sendAEAD,
		recvAEAD:    recvAEAD,
	}
	e.lastInitNano[peerPub] = tsNano
	e.installSessionLocked(sess)
	e.mu.Unlock()

	respAEAD, err := chacha20poly1305.New(respKey)
	if err != nil {
		return zeroPub, nil, err
	}
	var respPlain [8]byte
	binary.LittleEndian.PutUint32(respPlain[0:4], peerIdx)
	binary.LittleEndian.PutUint32(respPlain[4:8], localIdx)
	respCT := respAEAD.Seal(nil, zeroNonce[:], respPlain[:], respAAD(peerEphBytes, localEphBytes))

	// Resp body: receiverIdx(4) || ephPub_B(32) || respCT(24) = 60 bytes
	out := make([]byte, 4+32+len(respCT))
	binary.LittleEndian.PutUint32(out[0:4], peerIdx)
	copy(out[4:36], localEphBytes[:])
	copy(out[36:], respCT)
	return peerPub, out, nil
}

// HandleHandshakeResp completes an outbound handshake and installs the initiator session.
func (e *Engine) HandleHandshakeResp(body []byte) (*Session, error) {
	if len(body) != 4+32+8+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("invalid handshake resp size %d", len(body))
	}
	localIdx := binary.LittleEndian.Uint32(body[0:4])
	var peerEphBytes [32]byte
	copy(peerEphBytes[:], body[4:36])
	respCT := body[36:]

	e.mu.Lock()
	ph, ok := e.pendingByIdx[localIdx]
	if ok {
		delete(e.pendingByIdx, localIdx)
	}
	e.mu.Unlock()
	if !ok {
		return nil, errors.New("unknown or expired handshake index")
	}

	peerEph, err := ecdh.X25519().NewPublicKey(peerEphBytes[:])
	if err != nil {
		return nil, err
	}
	ssSE, err := e.id.ecdhPriv.ECDH(peerEph)
	if err != nil {
		return nil, err
	}
	ssEE, err := ph.ephPriv.ECDH(peerEph)
	if err != nil {
		return nil, err
	}

	// Note: respKey depends on peerIdx too? Wait: we haven't decrypted peerIdx yet!
	// Let's check: deriveSessionKeys derives respKey using localIdx (known!) and epk_A, epk_B, then transport keys bind peerIdx too.
	respKey, initToRespKey, respToInitKey, peerIdx, err := openRespAndDeriveKeys(
		ph.ssStatic, ph.ssES, ssSE, ssEE, ph.ephPub, peerEphBytes, localIdx, respCT,
	)
	_ = respKey
	if err != nil {
		return nil, err
	}

	sendAEAD, err := chacha20poly1305.New(initToRespKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(respToInitKey)
	if err != nil {
		return nil, err
	}

	sess := &Session{
		Peer:        ph.peer,
		LocalIndex:  localIdx,
		RemoteIndex: peerIdx,
		CreatedAt:   time.Now(),
		sendAEAD:    sendAEAD,
		recvAEAD:    recvAEAD,
	}
	e.mu.Lock()
	e.installSessionLocked(sess)
	e.mu.Unlock()
	return sess, nil
}

func (e *Engine) installSessionLocked(s *Session) {
	if oldPrev := e.prevByPub[s.Peer]; oldPrev != nil {
		delete(e.byIndex, oldPrev.LocalIndex)
	}
	if cur := e.currentByPub[s.Peer]; cur != nil {
		e.prevByPub[s.Peer] = cur
	}
	e.currentByPub[s.Peer] = s
	e.byIndex[s.LocalIndex] = s
}

func (e *Engine) gcPendingLocked() {
	cutoff := time.Now().Add(-30 * time.Second)
	for idx, p := range e.pendingByIdx {
		if p.createdAt.Before(cutoff) {
			delete(e.pendingByIdx, idx)
		}
	}
}

func computeStaticProof(ssStatic []byte, ephA [32]byte, responderPub types.PublicKey, idxA uint32, tsNano int64) [32]byte {
	mac := hmac.New(sha256.New, ssStatic)
	mac.Write([]byte("wanghole-v1-init-static"))
	mac.Write(ephA[:])
	mac.Write(responderPub[:])
	var buf [12]byte
	binary.LittleEndian.PutUint32(buf[0:4], idxA)
	binary.LittleEndian.PutUint64(buf[4:12], uint64(tsNano))
	mac.Write(buf[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func deriveInitKey(ssES []byte, ephA [32]byte, responderPub types.PublicKey) ([]byte, error) {
	info := make([]byte, 0, 16+64)
	info = append(info, "wanghole-v1-init"...)
	info = append(info, ephA[:]...)
	info = append(info, responderPub[:]...)
	return hkdf.Key(sha256.New, ssES, []byte("wanghole-v1-salt"), string(info), chacha20poly1305.KeySize)
}

func initAAD(ephA [32]byte, responderPub types.PublicKey) []byte {
	aad := make([]byte, 0, 14+64)
	aad = append(aad, "wanghole-v1-ik"...)
	aad = append(aad, ephA[:]...)
	aad = append(aad, responderPub[:]...)
	return aad
}

func respAAD(ephA, ephB [32]byte) []byte {
	aad := make([]byte, 0, 16+64)
	aad = append(aad, "wanghole-v1-resp"...)
	aad = append(aad, ephA[:]...)
	aad = append(aad, ephB[:]...)
	return aad
}

func deriveHandshakeMaster(ssStatic, ssES, ssSE, ssEE []byte, ephA, ephB [32]byte, idxA uint32) ([]byte, error) {
	ikm := make([]byte, 0, 128)
	ikm = append(ikm, ssStatic...)
	ikm = append(ikm, ssES...)
	ikm = append(ikm, ssSE...)
	ikm = append(ikm, ssEE...)

	info := make([]byte, 0, 19+64+4)
	info = append(info, "wanghole-v1-session"...)
	info = append(info, ephA[:]...)
	info = append(info, ephB[:]...)
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], idxA)
	info = append(info, b[:]...)

	return hkdf.Key(sha256.New, ikm, []byte("wanghole-v1-session-salt"), string(info), 32)
}

func deriveSessionKeys(ssStatic, ssES, ssSE, ssEE []byte, ephA, ephB [32]byte, idxA, idxB uint32) (respKey, initToResp, respToInit []byte, err error) {
	master, err := deriveHandshakeMaster(ssStatic, ssES, ssSE, ssEE, ephA, ephB, idxA)
	if err != nil {
		return nil, nil, nil, err
	}
	respKey, err = hkdf.Key(sha256.New, master, nil, "resp-aead", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	var ids [8]byte
	binary.LittleEndian.PutUint32(ids[0:4], idxA)
	binary.LittleEndian.PutUint32(ids[4:8], idxB)
	initToResp, err = hkdf.Key(sha256.New, master, ids[:], "transport-i2r", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	respToInit, err = hkdf.Key(sha256.New, master, ids[:], "transport-r2i", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	return respKey, initToResp, respToInit, nil
}

func openRespAndDeriveKeys(ssStatic, ssES, ssSE, ssEE []byte, ephA, ephB [32]byte, idxA uint32, respCT []byte) (respKey, initToResp, respToInit []byte, idxB uint32, err error) {
	master, err := deriveHandshakeMaster(ssStatic, ssES, ssSE, ssEE, ephA, ephB, idxA)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	respKey, err = hkdf.Key(sha256.New, master, nil, "resp-aead", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	respAEAD, err := chacha20poly1305.New(respKey)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	var zeroNonce [chacha20poly1305.NonceSize]byte
	plain, err := respAEAD.Open(nil, zeroNonce[:], respCT, respAAD(ephA, ephB))
	if err != nil {
		return nil, nil, nil, 0, errors.New("decrypt handshake resp failed")
	}
	gotIdxA := binary.LittleEndian.Uint32(plain[0:4])
	if gotIdxA != idxA {
		return nil, nil, nil, 0, errors.New("handshake resp initiator index mismatch")
	}
	idxB = binary.LittleEndian.Uint32(plain[4:8])

	var ids [8]byte
	binary.LittleEndian.PutUint32(ids[0:4], idxA)
	binary.LittleEndian.PutUint32(ids[4:8], idxB)
	initToResp, err = hkdf.Key(sha256.New, master, ids[:], "transport-i2r", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	respToInit, err = hkdf.Key(sha256.New, master, ids[:], "transport-r2i", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	return respKey, initToResp, respToInit, idxB, nil
}

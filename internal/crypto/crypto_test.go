package crypto

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/thiskevinwang/wanghole/internal/types"
)

func TestHandshakeAndTransport(t *testing.T) {
	aliceID, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	alice := NewEngine(aliceID, func(pub types.PublicKey) bool { return pub == bobID.PublicKey })
	bob := NewEngine(bobID, func(pub types.PublicKey) bool { return pub == aliceID.PublicKey })

	initBody, err := alice.CreateHandshakeInit(bobID.PublicKey)
	if err != nil {
		t.Fatalf("CreateHandshakeInit: %v", err)
	}

	gotPeer, respBody, err := bob.HandleHandshakeInit(initBody)
	if err != nil {
		t.Fatalf("HandleHandshakeInit: %v", err)
	}
	if gotPeer != aliceID.PublicKey {
		t.Fatalf("got peer %s, want %s", gotPeer, aliceID.PublicKey)
	}

	// Replay of identical HandshakeInit must be rejected.
	if _, _, err := bob.HandleHandshakeInit(initBody); err == nil {
		t.Fatal("expected replayed HandshakeInit to fail")
	}

	aliceSess, err := alice.HandleHandshakeResp(respBody)
	if err != nil {
		t.Fatalf("HandleHandshakeResp: %v", err)
	}
	bobSess := bob.ActiveSession(aliceID.PublicKey)
	if bobSess == nil {
		t.Fatal("bob missing active session")
	}

	// Bidirectional encrypted transport + replay rejection.
	msg1 := []byte("hello across wanghole mesh")
	rIdx, seq, ct := aliceSess.Seal(msg1)
	lookup := bob.SessionByIndex(rIdx)
	if lookup == nil {
		t.Fatal("bob session lookup by receiver index failed")
	}
	pt, err := lookup.Open(rIdx, seq, ct)
	if err != nil {
		t.Fatalf("bob Open: %v", err)
	}
	if !bytes.Equal(pt, msg1) {
		t.Fatalf("got %q, want %q", pt, msg1)
	}

	// Replaying exact same ciphertext/counter must fail.
	if _, err := lookup.Open(rIdx, seq, ct); err == nil {
		t.Fatal("expected replay to be rejected")
	}

	// Reverse direction Bob -> Alice.
	msg2 := []byte("reply from bob")
	rIdx2, seq2, ct2 := bobSess.Seal(msg2)
	pt2, err := alice.SessionByIndex(rIdx2).Open(rIdx2, seq2, ct2)
	if err != nil {
		t.Fatalf("alice Open: %v", err)
	}
	if !bytes.Equal(pt2, msg2) {
		t.Fatalf("got %q, want %q", pt2, msg2)
	}
}

func TestSimultaneousHandshakeGlare(t *testing.T) {
	aliceID, _ := GenerateIdentity()
	bobID, _ := GenerateIdentity()

	alice := NewEngine(aliceID, nil)
	bob := NewEngine(bobID, nil)

	initA, err := alice.CreateHandshakeInit(bobID.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	initB, err := bob.CreateHandshakeInit(aliceID.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	_, respFromBob, err := bob.HandleHandshakeInit(initA)
	if err != nil {
		t.Fatal(err)
	}
	_, respFromAlice, err := alice.HandleHandshakeInit(initB)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := alice.HandleHandshakeResp(respFromBob); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.HandleHandshakeResp(respFromAlice); err != nil {
		t.Fatal(err)
	}

	// Both sides can send immediately and the receiver's previous/current index table decrypts cleanly.
	rA, cA, ctA := alice.ActiveSession(bobID.PublicKey).Seal([]byte("from-alice"))
	gotA, err := bob.SessionByIndex(rA).Open(rA, cA, ctA)
	if err != nil || string(gotA) != "from-alice" {
		t.Fatalf("glare alice->bob failed: %v %q", err, gotA)
	}

	rB, cB, ctB := bob.ActiveSession(aliceID.PublicKey).Seal([]byte("from-bob"))
	gotB, err := alice.SessionByIndex(rB).Open(rB, cB, ctB)
	if err != nil || string(gotB) != "from-bob" {
		t.Fatalf("glare bob->alice failed: %v %q", err, gotB)
	}
}

func TestIdentityPersistenceAndSignedAuth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	id1, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if id1.PublicKey != id2.PublicKey || id1.SigningPub != id2.SigningPub {
		t.Fatal("reloaded identity did not match original")
	}

	auth := id1.SignAuth("register")
	if err := VerifySignedAuth(auth, "register", time.Now()); err != nil {
		t.Fatalf("VerifySignedAuth: %v", err)
	}
	if err := VerifySignedAuth(auth, "relay", time.Now()); err == nil {
		t.Fatal("expected wrong purpose to fail")
	}
}

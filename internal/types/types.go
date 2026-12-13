package types

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"
)

const KeySize = 32

// PublicKey is a 32-byte X25519 node public key used for peer key agreement and mesh routing.
type PublicKey [KeySize]byte

func (k PublicKey) IsZero() bool {
	return k == PublicKey{}
}

func (k PublicKey) Hex() string {
	return hex.EncodeToString(k[:])
}

func (k PublicKey) Short() string {
	h := k.Hex()
	return h[:10]
}

func (k PublicKey) String() string {
	return k.Hex()
}

func (k PublicKey) MarshalText() ([]byte, error) {
	return []byte(k.Hex()), nil
}

func (k *PublicKey) UnmarshalText(b []byte) error {
	parsed, err := ParsePublicKey(string(b))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

func ParsePublicKey(s string) (PublicKey, error) {
	var k PublicKey
	raw, err := hex.DecodeString(s)
	if err != nil {
		return k, fmt.Errorf("invalid public key hex: %w", err)
	}
	if len(raw) != KeySize {
		return k, fmt.Errorf("invalid public key length %d, want %d", len(raw), KeySize)
	}
	copy(k[:], raw)
	return k, nil
}

// PrivateKey is a 32-byte X25519 private key. String() redacts the key material.
type PrivateKey [KeySize]byte

func (k PrivateKey) IsZero() bool {
	return k == PrivateKey{}
}

func (k PrivateKey) String() string {
	return "[redacted-private-key]"
}

func (k PrivateKey) Hex() string {
	return hex.EncodeToString(k[:])
}

func (k PrivateKey) MarshalText() ([]byte, error) {
	return []byte(k.Hex()), nil
}

func (k *PrivateKey) UnmarshalText(b []byte) error {
	raw, err := hex.DecodeString(string(b))
	if err != nil {
		return fmt.Errorf("invalid private key hex: %w", err)
	}
	if len(raw) != KeySize {
		return fmt.Errorf("invalid private key length %d, want %d", len(raw), KeySize)
	}
	copy(k[:], raw)
	return nil
}

// SigningPublicKey is a 32-byte Ed25519 public key used to authenticate control, relay, and tunnel requests.
type SigningPublicKey [KeySize]byte

func (k SigningPublicKey) IsZero() bool {
	return k == SigningPublicKey{}
}

func (k SigningPublicKey) Hex() string {
	return hex.EncodeToString(k[:])
}

func (k SigningPublicKey) MarshalText() ([]byte, error) {
	return []byte(k.Hex()), nil
}

func (k *SigningPublicKey) UnmarshalText(b []byte) error {
	raw, err := hex.DecodeString(string(b))
	if err != nil {
		return fmt.Errorf("invalid signing public key hex: %w", err)
	}
	if len(raw) != KeySize {
		return fmt.Errorf("invalid signing public key length %d, want %d", len(raw), KeySize)
	}
	copy(k[:], raw)
	return nil
}

// Peer describes a node in the mesh network.
type Peer struct {
	PublicKey  PublicKey        `json:"public_key"`
	SigningKey SigningPublicKey `json:"signing_key"`
	Name       string           `json:"name"`
	VIP        netip.Addr       `json:"vip"`
	Endpoints  []netip.AddrPort `json:"endpoints,omitempty"`
	Online     bool             `json:"online"`
	LastSeen   time.Time        `json:"last_seen"`
}

// NetMap is the authoritative topology snapshot pushed by the control server to each node.
type NetMap struct {
	Version      uint64       `json:"version"`
	Self         Peer         `json:"self"`
	CIDR         netip.Prefix `json:"cidr"`
	Peers        []Peer       `json:"peers"`
	STUNUDPPort  int          `json:"stun_udp_port"`
	TunnelDomain string       `json:"tunnel_domain,omitempty"`
}

// SignedAuth attaches an Ed25519 proof-of-possession signature to control/relay/tunnel requests.
type SignedAuth struct {
	PublicKey  PublicKey        `json:"public_key"`
	SigningKey SigningPublicKey `json:"signing_key"`
	Timestamp  int64            `json:"timestamp"`
	Purpose    string           `json:"purpose"`
	Signature  string           `json:"signature"`
}

// RegisterRequest registers or refreshes a node with the control server.
type RegisterRequest struct {
	Auth      SignedAuth       `json:"auth"`
	Name      string           `json:"name"`
	AuthKey   string           `json:"auth_key,omitempty"`
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`
}

type RegisterResponse struct {
	NetMap NetMap `json:"netmap"`
}

type EndpointUpdateRequest struct {
	Auth      SignedAuth       `json:"auth"`
	Endpoints []netip.AddrPort `json:"endpoints"`
}

type CreateAuthKeyRequest struct {
	Label     string        `json:"label,omitempty"`
	Reusable  bool          `json:"reusable"`
	ExpiresIn time.Duration `json:"expires_in,omitempty"`
}

type AuthKeyInfo struct {
	Key       string    `json:"key"`
	Label     string    `json:"label,omitempty"`
	Reusable  bool      `json:"reusable"`
	Used      bool      `json:"used"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// TunnelMode selects an HTTP reverse-proxy ingress or a raw TCP port forwarder.
type TunnelMode string

const (
	TunnelHTTP TunnelMode = "http"
	TunnelTCP  TunnelMode = "tcp"
)

type TunnelRegistration struct {
	Auth        SignedAuth `json:"auth"`
	Mode        TunnelMode `json:"mode"`
	Subdomain   string     `json:"subdomain,omitempty"`
	RemotePort  int        `json:"remote_port,omitempty"`
	LocalTarget string     `json:"local_target,omitempty"`
}

type TunnelRegistrationAck struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	TunnelID   string `json:"tunnel_id,omitempty"`
	Subdomain  string `json:"subdomain,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	PublicURL  string `json:"public_url,omitempty"`
}

type ActiveTunnel struct {
	ID          string     `json:"id"`
	Mode        TunnelMode `json:"mode"`
	Subdomain   string     `json:"subdomain,omitempty"`
	RemotePort  int        `json:"remote_port,omitempty"`
	LocalTarget string     `json:"local_target"`
	PublicURL   string     `json:"public_url"`
	StartedAt   time.Time  `json:"started_at"`
}

// PeerStatus reports live connectivity metrics for a mesh peer.
type PeerStatus struct {
	PublicKey     PublicKey        `json:"public_key"`
	Name          string           `json:"name"`
	VIP           netip.Addr       `json:"vip"`
	Online        bool             `json:"online"`
	Path          string           `json:"path"` // "direct", "relay", or "idle"
	DirectAddr    string           `json:"direct_addr,omitempty"`
	Endpoints     []netip.AddrPort `json:"endpoints,omitempty"`
	HasSession    bool             `json:"has_session"`
	LastHandshake time.Time        `json:"last_handshake,omitempty"`
	LastRx        time.Time        `json:"last_rx,omitempty"`
	TxBytes       uint64           `json:"tx_bytes"`
	RxBytes       uint64           `json:"rx_bytes"`
	RTTMillis     float64          `json:"rtt_ms,omitempty"`
}

// DaemonStatus summarizes the local wanghole node state for `wanghole status`.
type DaemonStatus struct {
	Running      bool           `json:"running"`
	ServerURL    string         `json:"server_url"`
	Interface    string         `json:"interface"`
	Userspace    bool           `json:"userspace"`
	SOCKS5Addr   string         `json:"socks5_addr,omitempty"`
	Self         Peer           `json:"self"`
	CIDR         netip.Prefix   `json:"cidr"`
	RelayOnline  bool           `json:"relay_online"`
	PublicUDP    string         `json:"public_udp,omitempty"`
	Peers        []PeerStatus   `json:"peers"`
	Tunnels      []ActiveTunnel `json:"tunnels,omitempty"`
	NetMapVer    uint64         `json:"netmap_version"`
	StartedAt    time.Time      `json:"started_at"`
}

// PingResult captures a single mesh disco/ICMP ping measurement.
type PingResult struct {
	PeerName  string  `json:"peer_name"`
	PeerVIP   string  `json:"peer_vip"`
	Seq       int     `json:"seq"`
	RTTMillis float64 `json:"rtt_ms"`
	Path      string  `json:"path"` // "direct" or "relay"
	Endpoint  string  `json:"endpoint,omitempty"`
	Error     string  `json:"error,omitempty"`
}

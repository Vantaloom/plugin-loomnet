package p2p

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"

	loomnetp2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

const (
	OfferSchemePrefix  = "vtl-p2p-offer://"
	AnswerSchemePrefix = "vtl-p2p-answer://"
)

type SignedCapsule struct {
	Version       int                           `json:"v"`
	Kind          string                        `json:"k"` // "offer" | "answer"
	SessionID     string                        `json:"sid"`
	TargetSPKI    string                        `json:"tgtSpki,omitempty"` // Bound to Offer's SPKI on "answer"
	Card          loomwire.SignedNodeCard       `json:"card"`
	PunchNonceHex string                        `json:"pnonce"`
	NatBehavior   loomnetp2pv1.NatBehaviorClass `json:"nat"`
	MappedIPv4    string                        `json:"mip,omitempty"`
	MappedPort    uint32                        `json:"mport,omitempty"`
	PortDeltaStep int32                         `json:"delta,omitempty"`
	PBABlockSize  uint32                        `json:"pba,omitempty"`
	IPv6GUA       bool                          `json:"v6,omitempty"`
	Candidates    []string                      `json:"cands"`
	ExpiresUnixMs int64                         `json:"exp"`
	CapsuleSigHex string                        `json:"csig"`
}

func (c SignedCapsule) canonicalSigningBytes() ([]byte, error) {
	cp := c
	cp.CapsuleSigHex = ""
	return json.Marshal(cp)
}

// DerivePunchHMACKey derives the 32-byte per-session HMAC-SHA256 key from the offer's session ID, offerer SPKI, and 128-bit secret nonce.
func DerivePunchHMACKey(sessionID, offererSPKI, offerPunchNonceHex string) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("vtl-p2p-punch-v3|%s|%s|%s",
		strings.TrimSpace(sessionID),
		strings.ToLower(strings.TrimSpace(offererSPKI)),
		strings.ToLower(strings.TrimSpace(offerPunchNonceHex)),
	)))
	return sum[:]
}

func randomHex(byteLen int) string {
	b := make([]byte, byteLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// BuildCandidateList assembles deduplicated punch candidates ordered by priority:
//  1. Global Unicast IPv6 (`[2001:...]:port`)
//  2. Public STUN-mapped `mapped_ipv4:mapped_port`
//  3. Local LAN / CGNAT `100.64.0.0/10` hairpin candidates
func BuildCandidateList(prof *loomnetp2pv1.NatProfile, localPort uint32) []string {
	var out []string
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			return
		}
		if _, p, err := net.SplitHostPort(ep); err == nil && p != "" && p != "0" && !slices.Contains(out, ep) {
			out = append(out, ep)
		}
	}
	if prof != nil {
		// 1. IPv6 GUA candidates first
		for _, lc := range prof.GetLocalCandidates() {
			if strings.HasPrefix(lc, "[") {
				add(lc)
			}
		}
		// 2. Public STUN-mapped IPv4:Port (primary + all distinct multi-IP NAT witness mappings!)
		if prof.GetMappedIpv4() != "" && prof.GetMappedPort() > 0 {
			add(net.JoinHostPort(prof.GetMappedIpv4(), strconv.FormatUint(uint64(prof.GetMappedPort()), 10)))
		}
		for _, w := range prof.GetWitnesses() {
			if w.GetReachable() && w.GetMappedAddr() != "" {
				add(w.GetMappedAddr())
			}
		}
		// 3. LAN & CGNAT hairpin IPv4 candidates
		for _, lc := range prof.GetLocalCandidates() {
			if !strings.HasPrefix(lc, "[") {
				add(lc)
			}
		}
	}
	if len(out) == 0 && localPort > 0 {
		add(net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(localPort), 10)))
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

// MintSignedCapsule creates and Ed25519-signs an `"offer"` or `"answer"` P2P signaling capsule.
func MintSignedCapsule(
	id *loomwire.Identity,
	kind string,
	sessionID string,
	punchNonceHex string,
	targetSPKI string,
	nodeID, selfName, selfRole string,
	prof *loomnetp2pv1.NatProfile,
	localPort uint32,
	nowMs, expiresMs int64,
) (capsuleStr string, capObj SignedCapsule, err error) {
	if id == nil {
		return "", SignedCapsule{}, errors.New("p2p capsule: identity not initialized")
	}
	if kind != "offer" && kind != "answer" {
		return "", SignedCapsule{}, fmt.Errorf("invalid capsule kind %q", kind)
	}
	if sessionID == "" {
		sessionID = randomHex(8)
	}
	if punchNonceHex == "" {
		punchNonceHex = randomHex(16)
	}
	card, err := id.SignNodeCard(nodeID, selfName, selfRole, runtime.GOOS+"/"+runtime.GOARCH, nowMs)
	if err != nil {
		return "", SignedCapsule{}, err
	}
	c := SignedCapsule{
		Version:       3,
		Kind:          kind,
		SessionID:     sessionID,
		TargetSPKI:    strings.ToLower(strings.TrimSpace(targetSPKI)),
		Card:          card,
		PunchNonceHex: strings.ToLower(strings.TrimSpace(punchNonceHex)),
		Candidates:    BuildCandidateList(prof, localPort),
		ExpiresUnixMs: expiresMs,
	}
	if prof != nil {
		c.NatBehavior = prof.GetBehavior()
		c.MappedIPv4 = prof.GetMappedIpv4()
		c.MappedPort = prof.GetMappedPort()
		c.PortDeltaStep = prof.GetPortDeltaStep()
		c.PBABlockSize = prof.GetPbaBlockSize()
		c.IPv6GUA = prof.GetIpv6GuaAvailable()
	}
	canon, err := c.canonicalSigningBytes()
	if err != nil {
		return "", SignedCapsule{}, err
	}
	sig := ed25519.Sign(id.PrivateKey, canon)
	c.CapsuleSigHex = hex.EncodeToString(sig)

	rawJSON, err := json.Marshal(c)
	if err != nil {
		return "", SignedCapsule{}, err
	}
	pfx := OfferSchemePrefix
	if kind == "answer" {
		pfx = AnswerSchemePrefix
	}
	return pfx + base64.RawURLEncoding.EncodeToString(rawJSON), c, nil
}

// ParseAndVerifyCapsule decodes a `vtl-p2p-offer://...` or `vtl-p2p-answer://...` string and verifies
// both the inner `SignedNodeCard` SPKI binding AND the outer full-capsule Ed25519 signature + expiry.
func ParseAndVerifyCapsule(raw string, expectedKind string, nowMs int64) (*SignedCapsule, error) {
	trimmed := strings.TrimSpace(raw)
	var b64 string
	switch {
	case strings.HasPrefix(trimmed, OfferSchemePrefix):
		b64 = strings.TrimPrefix(trimmed, OfferSchemePrefix)
	case strings.HasPrefix(trimmed, AnswerSchemePrefix):
		b64 = strings.TrimPrefix(trimmed, AnswerSchemePrefix)
	default:
		return nil, errors.New("capsule must start with vtl-p2p-offer:// or vtl-p2p-answer://")
	}
	jsonBytes, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url capsule: %w", err)
	}
	var c SignedCapsule
	if err := json.Unmarshal(jsonBytes, &c); err != nil {
		return nil, fmt.Errorf("malformed capsule json: %w", err)
	}
	if c.Version != 3 || (expectedKind != "" && c.Kind != expectedKind) {
		return nil, fmt.Errorf("unexpected capsule version=%d kind=%q (want %q)", c.Version, c.Kind, expectedKind)
	}
	if c.SessionID == "" || len(c.PunchNonceHex) < 16 || len(c.Candidates) == 0 {
		return nil, errors.New("capsule missing session_id, punch_nonce, or candidates")
	}
	if c.ExpiresUnixMs < nowMs {
		return nil, errors.New("P2P capsule has expired")
	}
	if err := c.Card.Verify(); err != nil {
		return nil, fmt.Errorf("capsule identity card verification failed: %w", err)
	}
	pubBytes, pErr := hex.DecodeString(c.Card.PubKeyHex)
	sigBytes, sErr := hex.DecodeString(c.CapsuleSigHex)
	if pErr != nil || sErr != nil || len(pubBytes) != ed25519.PublicKeySize || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("capsule Ed25519 signature malformed")
	}
	canon, err := c.canonicalSigningBytes()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), canon, sigBytes) {
		return nil, errors.New("forged P2P capsule: Ed25519 signature verification failed")
	}
	return &c, nil
}

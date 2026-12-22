package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"

	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/loomwire"
)

const AlpnProtocol = loomwire.AlpnLoomNet

// Identity aliases `loomwire.Identity` so `loomnet` and all `loomnet.transport.*` plugins share one Ed25519 SPKI root.
type Identity = loomwire.Identity

// LoadOrCreateIdentity loads or generates a persistent Ed25519 node identity stored in `vault://loomnet/ed25519_seed`.
// A new Ed25519 seed is generated strictly when `errors.Is(err, config.ErrSecretNotFound)`.
func LoadOrCreateIdentity(ctx context.Context, vault config.Vault, nodeID string) (*Identity, error) {
	ref, err := config.NewSecretRef("loomnet", "ed25519_seed")
	if err != nil {
		return nil, err
	}

	var seed []byte
	existing, rErr := vault.ResolveSecret(ctx, ref)
	switch {
	case rErr == nil:
		if len(existing) != ed25519.SeedSize {
			return nil, fmt.Errorf("%w: loomnet ed25519_seed has invalid length %d (expected %d)", config.ErrVaultCorrupt, len(existing), ed25519.SeedSize)
		}
		seed = existing
	case errors.Is(rErr, config.ErrSecretNotFound):
		seed = make([]byte, ed25519.SeedSize)
		if _, gErr := rand.Read(seed); gErr != nil {
			return nil, gErr
		}
		if _, pErr := vault.PutSecret(ctx, "loomnet", "ed25519_seed", seed); pErr != nil {
			return nil, pErr
		}
	default:
		return nil, fmt.Errorf("loomnet: resolve identity seed from vault: %w", rErr)
	}

	return loomwire.IdentityFromSeed(seed, nodeID, nil)
}

func PeerSPKIFromTLS(cs tls.ConnectionState) (string, error) {
	return loomwire.PeerSPKIFromTLS(cs)
}

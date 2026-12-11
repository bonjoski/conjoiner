package attenuation

import (
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// MLDSA87PublicKeySize is the FIPS 204 ML-DSA-87 public key size in bytes.
	MLDSA87PublicKeySize = 2592
	// MLDSA87SignatureSize is the FIPS 204 ML-DSA-87 signature size in bytes.
	MLDSA87SignatureSize = 4627
)

var (
	// ErrExpiredEnvelope indicates a delegation envelope has passed its expiration time.
	ErrExpiredEnvelope = errors.New("delegation envelope is expired")
	// ErrInvalidEnvelopeSignature indicates signature verification failed.
	ErrInvalidEnvelopeSignature = errors.New("invalid envelope signature")
	// ErrBrokenDelegationChain indicates broken linkage between delegation hops.
	ErrBrokenDelegationChain = errors.New("broken delegation chain")
	// ErrMaxDepthExceeded indicates the delegation chain exceeded maximum allowed depth.
	ErrMaxDepthExceeded = errors.New("delegation chain exceeds maximum permitted depth")
)

const (
	// MaxDelegationDepth defines the maximum hops allowed in a sub-agent hierarchy.
	MaxDelegationDepth = 8
)

// DelegationPayload represents the canonical payload signed at each delegation hop.
type DelegationPayload struct {
	ParentTokenID  string   `json:"parent_token_id"`
	ChildPublicKey string   `json:"child_public_key"` // base64-encoded ML-DSA-87 public key
	Scopes         []string `json:"scopes"`
	IssuedAt       int64    `json:"iat"` // Unix epoch seconds
	ExpiresAt      int64    `json:"exp"` // Unix epoch seconds
	Depth          int      `json:"depth"`
}

// DelegationEnvelope contains the signed payload and cryptographic ML-DSA-87 proof.
type DelegationEnvelope struct {
	Payload   DelegationPayload `json:"payload"`
	Signature string            `json:"signature"` // base64-encoded ML-DSA-87 signature
}

// CanonicalDigest computes the SHA-512 digest of the canonical JSON representation of the payload.
func (p DelegationPayload) CanonicalDigest() ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal delegation payload: %w", err)
	}
	digest := sha512.Sum512(raw)
	return digest[:], nil
}

// CreateEnvelope creates and signs a new DelegationEnvelope from parent to child using ML-DSA-87.
func CreateEnvelope(
	parentTokenID string,
	childPubKey *mldsa.PublicKey,
	parentPrivKey *mldsa.PrivateKey,
	parentScope ScopeSet,
	requestedScope ScopeSet,
	ttl time.Duration,
	depth int,
) (*DelegationEnvelope, error) {
	if depth > MaxDelegationDepth {
		return nil, fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, depth, MaxDelegationDepth)
	}
	if childPubKey == nil {
		return nil, errors.New("child public key is required")
	}
	if childPubKey.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("child public key must use ML-DSA-87")
	}
	if parentPrivKey == nil {
		return nil, errors.New("parent private key is required")
	}
	if parentPrivKey.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("parent private key must use ML-DSA-87")
	}

	// Enforce scope attenuation invariant: ChildScope ⊆ ParentScope
	attenuated, err := Attenuate(parentScope, requestedScope)
	if err != nil {
		return nil, fmt.Errorf("scope attenuation failed: %w", err)
	}

	now := time.Now().UTC()
	payload := DelegationPayload{
		ParentTokenID:  parentTokenID,
		ChildPublicKey: base64.StdEncoding.EncodeToString(childPubKey.Bytes()),
		Scopes:         attenuated.Strings(),
		IssuedAt:       now.Unix(),
		ExpiresAt:      now.Add(ttl).Unix(),
		Depth:          depth,
	}

	digest, err := payload.CanonicalDigest()
	if err != nil {
		return nil, err
	}

	sig, err := parentPrivKey.Sign(nil, digest, nil)
	if err != nil {
		return nil, fmt.Errorf("failed signing delegation envelope with ML-DSA-87: %w", err)
	}

	return &DelegationEnvelope{
		Payload:   payload,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// Verify verifies the envelope's ML-DSA-87 signature against the parent public key and checks expiry.
func (e *DelegationEnvelope) Verify(parentPubKey *mldsa.PublicKey, now time.Time) error {
	if parentPubKey == nil {
		return ErrInvalidEnvelopeSignature
	}
	if parentPubKey.Parameters() != mldsa.MLDSA87() {
		return ErrInvalidEnvelopeSignature
	}
	if now.Unix() > e.Payload.ExpiresAt {
		return fmt.Errorf("%w: expired at %s, current %s", ErrExpiredEnvelope,
			time.Unix(e.Payload.ExpiresAt, 0).UTC(), now.UTC())
	}
	if strings.ContainsAny(e.Signature, "\r\n") {
		return fmt.Errorf("%w: signature contains line breaks", ErrInvalidEnvelopeSignature)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil {
		return fmt.Errorf("invalid base64 envelope signature: %w", err)
	}
	if len(sigBytes) != MLDSA87SignatureSize {
		return ErrInvalidEnvelopeSignature
	}

	digest, err := e.Payload.CanonicalDigest()
	if err != nil {
		return err
	}

	if err := mldsa.Verify(parentPubKey, digest, sigBytes, nil); err != nil {
		return ErrInvalidEnvelopeSignature
	}

	return nil
}

// VerifyChain verifies an entire chain of delegation envelopes from root to leaf.
// Enforces:
// 1. Monotonic scope decay: Scope_i ⊆ Scope_{i-1}
// 2. Signer linkage: Signer of hop i is Child of hop {i-1}
// 3. Cryptographic integrity of each ML-DSA-87 envelope
func VerifyChain(chain []DelegationEnvelope, rootPubKey *mldsa.PublicKey, now time.Time) error {
	if len(chain) == 0 {
		return errors.New("delegation chain cannot be empty")
	}
	if len(chain) > MaxDelegationDepth {
		return fmt.Errorf("%w: length %d > %d", ErrMaxDepthExceeded, len(chain), MaxDelegationDepth)
	}
	if rootPubKey == nil {
		return errors.New("root public key is required")
	}
	if rootPubKey.Parameters() != mldsa.MLDSA87() {
		return errors.New("root public key must use ML-DSA-87")
	}

	currentSignerPubKey := rootPubKey
	var currentScopeSet ScopeSet

	for i, env := range chain {
		if env.Payload.Depth != i+1 {
			return fmt.Errorf("%w: expected depth %d at hop %d, got %d",
				ErrBrokenDelegationChain, i+1, i, env.Payload.Depth)
		}

		if err := env.Verify(currentSignerPubKey, now); err != nil {
			return fmt.Errorf("envelope verification failed at hop %d: %w", i, err)
		}

		childScopeSet, err := NewScopeSet(env.Payload.Scopes...)
		if err != nil {
			return fmt.Errorf("invalid scopes at hop %d: %w", i, err)
		}

		// Enforce monotonic decay
		if i > 0 {
			if !IsSubset(childScopeSet, currentScopeSet) {
				return fmt.Errorf("%w at hop %d: child scope is not a subset of parent scope",
					ErrSupersetScopeDenied, i)
			}
		}

		if strings.ContainsAny(env.Payload.ChildPublicKey, "\r\n") {
			return fmt.Errorf("%w: child public key contains line breaks at hop %d", ErrBrokenDelegationChain, i)
		}
		childPubKeyBytes, err := base64.StdEncoding.DecodeString(env.Payload.ChildPublicKey)
		if err != nil {
			return fmt.Errorf("invalid child public key base64 at hop %d: %w", i, err)
		}
		if len(childPubKeyBytes) != MLDSA87PublicKeySize {
			return fmt.Errorf("%w: invalid child public key length %d at hop %d", ErrBrokenDelegationChain, len(childPubKeyBytes), i)
		}
		nextPub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), childPubKeyBytes)
		if err != nil {
			return fmt.Errorf("%w: invalid child ML-DSA-87 public key at hop %d: %v", ErrBrokenDelegationChain, i, err)
		}

		currentSignerPubKey = nextPub
		currentScopeSet = childScopeSet
	}

	return nil
}

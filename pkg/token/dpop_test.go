package token

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestDPoPProofValidation satisfies deliverable: test_dpop_proof_validation
func TestDPoPProofValidation(t *testing.T) {
	t.Run("test_dpop_proof_validation", func(t *testing.T) {
		key, err := GenerateDPoPKey()
		if err != nil {
			t.Fatalf("failed to generate dpop key: %v", err)
		}

		now := time.Now().UTC()
		replayCache := NewMemoryReplayCache()

		htm := "POST"
		htu := "https://iam.broker.local/token"
		accessToken := "test-access-token-xyz"

		// 1. Success case
		proof, err := key.CreateProof(htm, htu, accessToken)
		if err != nil {
			t.Fatalf("failed to create proof: %v", err)
		}

		payload, jwk, err := ValidateProof(proof, htm, htu, accessToken, 30*time.Second, replayCache, now)
		if err != nil {
			t.Fatalf("expected proof validation to succeed, got: %v", err)
		}

		if payload.HTM != htm {
			t.Errorf("expected htm %s, got %s", htm, payload.HTM)
		}
		if payload.HTU != htu {
			t.Errorf("expected htu %s, got %s", htu, payload.HTU)
		}
		if jwk.Thumbprint() != key.Thumbprint() {
			t.Errorf("expected thumbprint %s, got %s", key.Thumbprint(), jwk.Thumbprint())
		}

		// 2. Replay detection (re-submitting identical proof with same JTI)
		_, _, err = ValidateProof(proof, htm, htu, accessToken, 30*time.Second, replayCache, now)
		if err == nil {
			t.Fatalf("expected replayed proof to fail, got nil")
		}
		if !errors.Is(err, ErrDPoPProofReplayed) {
			t.Errorf("expected ErrDPoPProofReplayed, got: %v", err)
		}

		// 3. Method mismatch
		newProof, _ := key.CreateProof("POST", htu, accessToken)
		_, _, err = ValidateProof(newProof, "GET", htu, accessToken, 30*time.Second, replayCache, now)
		if err == nil || !errors.Is(err, ErrMethodMismatch) {
			t.Errorf("expected ErrMethodMismatch, got: %v", err)
		}

		// 4. URI mismatch
		newProof2, _ := key.CreateProof(htm, "https://wrong.uri", accessToken)
		_, _, err = ValidateProof(newProof2, htm, htu, accessToken, 30*time.Second, replayCache, now)
		if err == nil || !errors.Is(err, ErrURIMismatch) {
			t.Errorf("expected ErrURIMismatch, got: %v", err)
		}

		// 5. Access token hash (ath) mismatch
		newProof3, _ := key.CreateProof(htm, htu, "token-A")
		_, _, err = ValidateProof(newProof3, htm, htu, "token-B", 30*time.Second, replayCache, now)
		if err == nil || !errors.Is(err, ErrATHMismatch) {
			t.Errorf("expected ErrATHMismatch, got: %v", err)
		}

		// 6. Clock skew / Expiration
		future := now.Add(45 * time.Second)
		newProof4, _ := key.CreateProof(htm, htu, accessToken)
		_, _, err = ValidateProof(newProof4, htm, htu, accessToken, 30*time.Second, replayCache, future)
		if err == nil || !errors.Is(err, ErrDPoPProofExpired) {
			t.Errorf("expected ErrDPoPProofExpired, got: %v", err)
		}
	})
}

func TestDPoPKeyZeroization(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	if len(key.PrivateKey.Bytes()) != MLDSA87SeedSize {
		t.Fatalf("expected ML-DSA-87 seed size %d, got %d", MLDSA87SeedSize, len(key.PrivateKey.Bytes()))
	}

	key.Zeroize()

	if key.PrivateKey != nil {
		t.Errorf("expected private key to be nil after zeroization")
	}

	_, err = key.CreateProof("POST", "https://test", "")
	if err == nil {
		t.Errorf("expected error creating proof with zeroized key, got nil")
	}
}

func TestMalformedDPoPProofs(t *testing.T) {
	now := time.Now().UTC()
	cache := NewMemoryReplayCache()

	cases := []string{
		"not-enough-parts",
		"part1.part2",
		"invalid-base64.part2.part3",
		"..",
	}

	for _, tc := range cases {
		_, _, err := ValidateProof(tc, "POST", "https://uri", "", 30*time.Second, cache, now)
		if err == nil {
			t.Errorf("expected error for malformed proof '%s', got nil", tc)
		}
	}
}

func TestReplayCachePurge(t *testing.T) {
	cache := NewMemoryReplayCache()
	now := time.Now().UTC()

	_ = cache.CheckAndSet("id-1", now.Add(-10*time.Second)) // Expired
	_ = cache.CheckAndSet("id-2", now.Add(10*time.Second))  // Valid

	cache.PurgeExpired(now)

	if cache.Len() != 1 {
		t.Errorf("expected 1 entry after purge, got %d", cache.Len())
	}
}

func TestDeriveDPoPSubkey(t *testing.T) {
	rootKey := []byte("super-secret-root-key-32-bytes!!")
	sessionID := "ses-workstation-alpha-42"
	epoch := int64(1)

	// 1. Derivation must be deterministic across restarts
	key1, err := DeriveDPoPSubkey(rootKey, sessionID, epoch)
	if err != nil {
		t.Fatalf("Failed to derive DPoP key 1: %v", err)
	}

	key2, err := DeriveDPoPSubkey(rootKey, sessionID, epoch)
	if err != nil {
		t.Fatalf("Failed to derive DPoP key 2: %v", err)
	}

	if key1.Thumbprint() != key2.Thumbprint() {
		t.Fatalf("Expected identical thumbprint from deterministic derivation, got %s vs %s", key1.Thumbprint(), key2.Thumbprint())
	}

	// 2. Different epoch must produce distinct subkey
	keyEpoch2, err := DeriveDPoPSubkey(rootKey, sessionID, 2)
	if err != nil {
		t.Fatalf("Failed to derive epoch 2 key: %v", err)
	}
	if key1.Thumbprint() == keyEpoch2.Thumbprint() {
		t.Fatal("Expected different epoch to produce different thumbprint")
	}

	// 3. Different sessionID must produce distinct subkey
	keyOtherSession, err := DeriveDPoPSubkey(rootKey, "ses-other", 1)
	if err != nil {
		t.Fatalf("Failed to derive other session key: %v", err)
	}
	if key1.Thumbprint() == keyOtherSession.Thumbprint() {
		t.Fatal("Expected different session to produce different thumbprint")
	}

	// 4. Short key must fail closed
	_, err = DeriveDPoPSubkey([]byte("short"), sessionID, 1)
	if err == nil {
		t.Fatal("Expected short key < 16 bytes to fail")
	}
}

func TestCNSA2CompactDPoPAndAdversarialGuards(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	reg := NewMemoryDPoPKeyRegistry()
	kid, err := reg.Register(key.PublicKey)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	now := time.Now().UTC()
	cache := NewMemoryReplayCache()

	// 1. kid-compact ML-DSA-87 DPoP proof (~6.4 KiB, well below 8 KiB HTTP header comfort margin & 16 KiB cap)
	compactProof, err := key.CreateCompactProof("EXEC", "tool://git", "tok-abc", "nonce-123")
	if err != nil {
		t.Fatalf("CreateCompactProof: %v", err)
	}
	if len(compactProof) > 8*1024 {
		t.Fatalf("expected compact ML-DSA-87 DPoP proof <= 8 KiB, got %d bytes", len(compactProof))
	}
	_, resolvedJWK, err := ValidateProofWithKeyResolver(compactProof, "EXEC", "tool://git", "tok-abc", "nonce-123", 30*time.Second, cache, now, reg)
	if err != nil {
		t.Fatalf("ValidateProofWithKeyResolver(compact) failed: %v", err)
	}
	if resolvedJWK.Thumbprint() != kid {
		t.Fatalf("thumbprint mismatch: got %s, want %s", resolvedJWK.Thumbprint(), kid)
	}

	// 2. Without resolver, kid-compact proof must fail closed
	compactProof2, _ := key.CreateCompactProof("EXEC", "tool://git", "tok-abc", "")
	if _, _, err := ValidateProof(compactProof2, "EXEC", "tool://git", "tok-abc", 30*time.Second, cache, now); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK without resolver, got %v", err)
	}

	// 3. Oversized >16 KiB DPoP proof must be rejected pre-decode (DoS bound)
	hugeProof := strings.Repeat("A", MaxDPoPHeaderBytes+1)
	if _, _, err := ValidateProof(hugeProof, "EXEC", "tool://git", "", 30*time.Second, cache, now); !errors.Is(err, ErrDPoPProofTooLarge) {
		t.Fatalf("expected ErrDPoPProofTooLarge, got %v", err)
	}

	// 4. Embedded newline in DPoP proof must fail closed
	fullProof, _ := key.CreateProof("EXEC", "tool://git", "tok-abc")
	nlProof := fullProof[:20] + "\n" + fullProof[20:]
	if _, _, err := ValidateProof(nlProof, "EXEC", "tool://git", "tok-abc", 30*time.Second, cache, now); !errors.Is(err, ErrInvalidDPoPProof) {
		t.Fatalf("expected ErrInvalidDPoPProof for newline-injected proof, got %v", err)
	}

	// 5. Downgrade attack: forged header claiming EdDSA or ML-DSA-65 with wrong-size signature MUST fail closed
	for _, downgradedAlg := range []string{"EdDSA", "ML-DSA-65"} {
		badHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"dpop+jwt","alg":"` + downgradedAlg + `","kid":"` + kid + `"}`))
		badPay := base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"downgrade-1","htm":"EXEC","htu":"tool://git","iat":` + fmt.Sprintf("%d", now.Unix()) + `}`))
		badSig := base64.RawURLEncoding.EncodeToString(make([]byte, MLDSA87SignatureSize))
		if _, _, err := ValidateProofWithKeyResolver(badHdr+"."+badPay+"."+badSig, "EXEC", "tool://git", "", "", 30*time.Second, cache, now, reg); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("expected ErrUnsupportedAlgorithm for downgraded alg %q, got %v", downgradedAlg, err)
		}
	}
	// Wrong signature length (e.g. 3309-byte ML-DSA-65 sig) MUST fail closed before Verify
	parts := strings.Split(compactProof, ".")
	shortSig := base64.RawURLEncoding.EncodeToString(make([]byte, 3309))
	if _, _, err := ValidateProofWithKeyResolver(parts[0]+"."+parts[1]+"."+shortSig, "EXEC", "tool://git", "tok-abc", "nonce-123", 30*time.Second, cache, now, reg); !errors.Is(err, ErrInvalidDPoPProof) {
		t.Fatalf("expected ErrInvalidDPoPProof for wrong-length signature, got %v", err)
	}

	// 6. Bounded MemoryDPoPKeyRegistry enforces maxEntries eviction & Unregister
	bounded := NewBoundedMemoryDPoPKeyRegistry(2)
	k1, _ := GenerateDPoPKey()
	k2, _ := GenerateDPoPKey()
	k3, _ := GenerateDPoPKey()
	kid1, _ := bounded.Register(k1.PublicKey)
	kid2, _ := bounded.Register(k2.PublicKey)
	kid3, _ := bounded.Register(k3.PublicKey)
	if bounded.Len() != 2 {
		t.Fatalf("expected bounded registry len=2, got %d", bounded.Len())
	}
	if _, ok := bounded.ResolveDPoPKey(kid1); ok {
		t.Fatalf("expected oldest kid %s to be evicted", kid1)
	}
	bounded.Unregister(kid2)
	if bounded.Len() != 1 {
		t.Fatalf("expected len=1 after Unregister(%s), got %d", kid2, bounded.Len())
	}
	if _, ok := bounded.ResolveDPoPKey(kid3); !ok {
		t.Fatalf("expected newest kid %s to remain registered", kid3)
	}
}

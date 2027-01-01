package token

import (
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const (
	// MLDSA87Algorithm is the canonical JOSE/CNSA 2.0 algorithm identifier for FIPS 204 ML-DSA-87.
	MLDSA87Algorithm = "ML-DSA-87"
	// MLDSA87PublicKeySize is the exact byte length of an ML-DSA-87 public key.
	MLDSA87PublicKeySize = 2592
	// MLDSA87SignatureSize is the exact byte length of an ML-DSA-87 signature.
	MLDSA87SignatureSize = 4627
	// MLDSA87SeedSize is the exact byte length of an ML-DSA-87 private key seed.
	MLDSA87SeedSize = 32
	// MaxDPoPHeaderBytes enforces the strict 16 KiB ceiling on DPoP proof JWT headers
	// to defeat ML-DSA-87 signature/header amplification DoS while accommodating both
	// kid-compact (~6.4 KiB) and full embedded-JWK (~9.8 KiB) proofs.
	MaxDPoPHeaderBytes = 16 * 1024
)

var (
	// ErrInvalidDPoPProof indicates malformed DPoP proof JWT.
	ErrInvalidDPoPProof = errors.New("invalid dpop proof")
	// ErrDPoPProofTooLarge indicates the DPoP proof exceeded MaxDPoPHeaderBytes (16 KiB).
	ErrDPoPProofTooLarge = errors.New("dpop proof exceeds maximum 16 KiB header limit")
	// ErrUnsupportedAlgorithm indicates a non-ML-DSA-87 algorithm.
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm: only ML-DSA-87 is permitted")
	// ErrInvalidJWK indicates malformed or non-ML-DSA-87 AKP JWK.
	ErrInvalidJWK = errors.New("invalid jwk: expected AKP with ML-DSA-87 algorithm")
	// ErrDPoPProofExpired indicates proof timestamp is outside acceptable clock skew.
	ErrDPoPProofExpired = errors.New("dpop proof expired or timestamp outside acceptable skew window")
	// ErrMethodMismatch indicates the proof htm did not match the request method.
	ErrMethodMismatch = errors.New("dpop proof htm (method) mismatch")
	// ErrURIMismatch indicates the proof htu did not match the request URI.
	ErrURIMismatch = errors.New("dpop proof htu (uri) mismatch")
	// ErrATHMismatch indicates the proof ath did not match the hash of the presented access token.
	ErrATHMismatch = errors.New("dpop proof ath (access token hash) mismatch")
	// ErrDPoPProofReplayed indicates proof jti has already been observed within the validity window.
	ErrDPoPProofReplayed = errors.New("dpop proof replayed: jti already consumed")
	// ErrDPoPNonceMismatch indicates proof nonce did not match expected nonce.
	ErrDPoPNonceMismatch = errors.New("dpop proof nonce mismatch")
	// ErrDPoPNonceRequired indicates an expected nonce was omitted from the proof.
	ErrDPoPNonceRequired = errors.New("dpop proof missing required nonce")
)

// JWK represents an Algorithm Key Pair (AKP) JWK for FIPS 204 ML-DSA-87.
type JWK struct {
	Kty string `json:"kty"` // Must be "AKP"
	Alg string `json:"alg"` // Must be "ML-DSA-87"
	Pub string `json:"pub"` // base64url-encoded ML-DSA-87 public key without padding
}

// Thumbprint computes the CNSA 2.0 SHA-512 JWK Thumbprint for the AKP key.
// Canonical JSON order: {"alg":"ML-DSA-87","kty":"AKP","pub":"..."}
func (k JWK) Thumbprint() string {
	canonicalJSON := fmt.Sprintf(`{"alg":"%s","kty":"%s","pub":"%s"}`, k.Alg, k.Kty, k.Pub)
	digest := sha512.Sum512([]byte(canonicalJSON))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// DPoPKeyResolver resolves a registered ML-DSA-87 public key by its kid (JWK thumbprint)
// for kid-compact (~6.4 KiB) DPoP proofs that omit the 2,592-byte inline JWK.
type DPoPKeyResolver interface {
	ResolveDPoPKey(kid string) (*mldsa.PublicKey, bool)
}

const defaultMaxDPoPKeys = 4096

type dpopKeyEntry struct {
	pub       *mldsa.PublicKey
	createdAt time.Time
}

// MemoryDPoPKeyRegistry is a bounded, goroutine-safe registry mapping kid thumbprints
// to ML-DSA-87 public keys for kid-compact DPoP verification.
type MemoryDPoPKeyRegistry struct {
	mu         sync.RWMutex
	maxEntries int
	keys       map[string]dpopKeyEntry
}

// NewMemoryDPoPKeyRegistry creates a new bounded in-memory DPoP key registry (default 4096 keys).
func NewMemoryDPoPKeyRegistry() *MemoryDPoPKeyRegistry {
	return NewBoundedMemoryDPoPKeyRegistry(defaultMaxDPoPKeys)
}

// NewBoundedMemoryDPoPKeyRegistry creates a bounded in-memory DPoP key registry with explicit maxEntries.
func NewBoundedMemoryDPoPKeyRegistry(maxEntries int) *MemoryDPoPKeyRegistry {
	if maxEntries <= 0 {
		maxEntries = defaultMaxDPoPKeys
	}
	return &MemoryDPoPKeyRegistry{
		maxEntries: maxEntries,
		keys:       make(map[string]dpopKeyEntry),
	}
}

// Register binds an ML-DSA-87 public key under its canonical SHA-512 JWK thumbprint (kid),
// evicting the oldest entry if the bounded capacity has been reached.
func (r *MemoryDPoPKeyRegistry) Register(pub *mldsa.PublicKey) (string, error) {
	if pub == nil {
		return "", ErrInvalidJWK
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return "", ErrInvalidJWK
	}
	kid := ComputeJWKThumbprint(pub)
	now := time.Now().UTC()

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.keys[kid]; !exists && len(r.keys) >= r.maxEntries {
		var oldestKid string
		var oldestTime time.Time
		for k, entry := range r.keys {
			if oldestKid == "" || entry.createdAt.Before(oldestTime) {
				oldestKid = k
				oldestTime = entry.createdAt
			}
		}
		if oldestKid != "" {
			delete(r.keys, oldestKid)
		}
	}
	r.keys[kid] = dpopKeyEntry{pub: pub, createdAt: now}
	return kid, nil
}

// Unregister removes a previously registered ML-DSA-87 public key by kid.
func (r *MemoryDPoPKeyRegistry) Unregister(kid string) {
	if r == nil || strings.TrimSpace(kid) == "" {
		return
	}
	r.mu.Lock()
	delete(r.keys, kid)
	r.mu.Unlock()
}

// Len returns the number of keys currently stored in the registry.
func (r *MemoryDPoPKeyRegistry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	n := len(r.keys)
	r.mu.RUnlock()
	return n
}

// ResolveDPoPKey returns the registered ML-DSA-87 public key for kid.
func (r *MemoryDPoPKeyRegistry) ResolveDPoPKey(kid string) (*mldsa.PublicKey, bool) {
	if r == nil || strings.TrimSpace(kid) == "" {
		return nil, false
	}
	r.mu.RLock()
	entry, ok := r.keys[kid]
	r.mu.RUnlock()
	return entry.pub, ok
}

// DPoPKey encapsulates an ephemeral ML-DSA-87 keypair for DPoP proof generation.
type DPoPKey struct {
	PrivateKey *mldsa.PrivateKey
	PublicKey  *mldsa.PublicKey
}

// LogValue redacts the ML-DSA-87 private key when logging DPoPKey via slog.
func (k DPoPKey) LogValue() slog.Value {
	privState := "<nil>"
	if k.PrivateKey != nil {
		privState = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("thumbprint", (&k).Thumbprint()),
		slog.String("private_key", privState),
	)
}

// GenerateDPoPKey generates a new ephemeral ML-DSA-87 DPoP keypair in memory.
func GenerateDPoPKey() (*DPoPKey, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed to generate ephemeral ML-DSA-87 key: %w", err)
	}
	return &DPoPKey{
		PrivateKey: priv,
		PublicKey:  priv.PublicKey(),
	}, nil
}

// NewDPoPKeyFromSeed instantiates an ML-DSA-87 DPoP keypair from a 32-byte seed,
// copying and zeroizing the temporary seed buffer immediately after instantiation.
func NewDPoPKeyFromSeed(seed []byte) (*DPoPKey, error) {
	if len(seed) != MLDSA87SeedSize {
		return nil, fmt.Errorf("invalid ML-DSA-87 seed length %d (expected %d)", len(seed), MLDSA87SeedSize)
	}
	buf := make([]byte, MLDSA87SeedSize)
	copy(buf, seed)
	defer clear(buf)

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), buf)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate ML-DSA-87 key from seed: %w", err)
	}
	return &DPoPKey{
		PrivateKey: priv,
		PublicKey:  priv.PublicKey(),
	}, nil
}

// DeriveDPoPSubkey deterministically derives an ephemeral ML-DSA-87 DPoP keypair
// from an ambient session root key, sessionID, and epoch counter using HMAC-SHA512.
func DeriveDPoPSubkey(sessionRootKey []byte, sessionID string, epoch int64) (*DPoPKey, error) {
	if len(sessionRootKey) < 16 {
		return nil, errors.New("session root key must be at least 16 bytes")
	}
	if sessionID == "" {
		return nil, errors.New("session ID cannot be empty")
	}
	h := hmac.New(sha512.New, sessionRootKey)
	h.Write([]byte(fmt.Sprintf("conjoiner:dpop:v2:%s:%d", sessionID, epoch)))
	sum := h.Sum(nil)
	defer clear(sum)

	seed := make([]byte, MLDSA87SeedSize)
	copy(seed, sum[:MLDSA87SeedSize])
	defer clear(seed)

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("failed to derive ML-DSA-87 subkey: %w", err)
	}
	return &DPoPKey{
		PrivateKey: priv,
		PublicKey:  priv.PublicKey(),
	}, nil
}

// JWK returns the AKP JWK representation of the ML-DSA-87 public key.
func (k *DPoPKey) JWK() JWK {
	if k == nil || k.PublicKey == nil {
		return JWK{}
	}
	return JWK{
		Kty: "AKP",
		Alg: MLDSA87Algorithm,
		Pub: base64.RawURLEncoding.EncodeToString(k.PublicKey.Bytes()),
	}
}

// Thumbprint returns the SHA-512 JWK thumbprint of the public key.
func (k *DPoPKey) Thumbprint() string {
	return k.JWK().Thumbprint()
}

// Zeroize drops the private key reference so subsequent signing attempts fail closed.
func (k *DPoPKey) Zeroize() {
	if k != nil {
		k.PrivateKey = nil
	}
}

// DPoPHeader defines the JWS header for RFC 9449 / CNSA 2.0 DPoP proofs.
// Full mode embeds JWK (~9.8 KiB proof); kid-compact mode omits JWK and supplies Kid (~6.4 KiB proof).
type DPoPHeader struct {
	Typ string `json:"typ"`           // Must be "dpop+jwt"
	Alg string `json:"alg"`           // Must be "ML-DSA-87"
	Kid string `json:"kid,omitempty"` // Canonical SHA-512 JWK thumbprint for kid-compact proofs
	JWK *JWK   `json:"jwk,omitempty"` // Embedded ML-DSA-87 AKP public key
}

// DPoPPayload defines the JWT claims for RFC 9449 DPoP proofs.
type DPoPPayload struct {
	JTI   string `json:"jti"`             // Unique proof ID
	HTM   string `json:"htm"`             // HTTP method (or action string)
	HTU   string `json:"htu"`             // HTTP URI (or resource identifier)
	IAT   int64  `json:"iat"`             // Issued at epoch seconds
	ATH   string `json:"ath,omitempty"`   // Access Token Hash (SHA-512)
	Nonce string `json:"nonce,omitempty"` // Server- or session-bound anti-replay nonce
}

// ComputeATH computes the CNSA 2.0 access token hash: base64url(sha512(accessToken)).
func ComputeATH(accessToken string) string {
	if accessToken == "" {
		return ""
	}
	digest := sha512.Sum512([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// GenerateRandomJTI produces a secure random identifier for JTI claims.
func GenerateRandomJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto rand failed: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CreateProof generates an ML-DSA-87 DPoP proof JWT with an embedded AKP JWK.
func (k *DPoPKey) CreateProof(htm, htu, accessToken string) (string, error) {
	return k.CreateProofWithNonce(htm, htu, accessToken, "")
}

// CreateProofWithNonce generates an ML-DSA-87 DPoP proof JWT with an explicit nonce and embedded AKP JWK.
func (k *DPoPKey) CreateProofWithNonce(htm, htu, accessToken, nonce string) (string, error) {
	jwk := k.JWK()
	return k.signProof(DPoPHeader{
		Typ: "dpop+jwt",
		Alg: MLDSA87Algorithm,
		JWK: &jwk,
	}, htm, htu, accessToken, nonce)
}

// CreateCompactProof generates a kid-compact (~6.4 KiB) ML-DSA-87 DPoP proof JWT that omits the
// 2,592-byte public key from the header and references it via its SHA-512 JWK thumbprint (kid).
func (k *DPoPKey) CreateCompactProof(htm, htu, accessToken, nonce string) (string, error) {
	if k == nil || k.PublicKey == nil {
		return "", errors.New("cannot create compact proof: public key is nil")
	}
	return k.signProof(DPoPHeader{
		Typ: "dpop+jwt",
		Alg: MLDSA87Algorithm,
		Kid: k.Thumbprint(),
	}, htm, htu, accessToken, nonce)
}

func (k *DPoPKey) signProof(header DPoPHeader, htm, htu, accessToken, nonce string) (string, error) {
	if k == nil || k.PrivateKey == nil {
		return "", errors.New("cannot create proof: private key has been zeroized")
	}
	if k.PrivateKey.PublicKey().Parameters() != mldsa.MLDSA87() {
		return "", ErrUnsupportedAlgorithm
	}

	jti, err := GenerateRandomJTI()
	if err != nil {
		return "", err
	}

	payload := DPoPPayload{
		JTI:   jti,
		HTM:   strings.ToUpper(htm),
		HTU:   htu,
		IAT:   time.Now().UTC().Unix(),
		ATH:   ComputeATH(accessToken),
		Nonce: nonce,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("failed marshaling header: %w", err)
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("failed marshaling payload: %w", err)
	}

	headerEnc := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadEnc := base64.RawURLEncoding.EncodeToString(payloadJSON)

	signingInput := headerEnc + "." + payloadEnc
	sig, err := k.PrivateKey.Sign(nil, []byte(signingInput), nil)
	if err != nil {
		return "", fmt.Errorf("failed signing DPoP proof with ML-DSA-87: %w", err)
	}
	sigEnc := base64.RawURLEncoding.EncodeToString(sig)

	return signingInput + "." + sigEnc, nil
}

// ValidateProof verifies an ML-DSA-87 DPoP proof JWT with an embedded JWK.
func ValidateProof(
	proofJWT string,
	expectedMethod string,
	expectedURI string,
	accessToken string,
	maxSkew time.Duration,
	replayCache ReplayCache,
	now time.Time,
) (*DPoPPayload, *JWK, error) {
	return ValidateProofWithNonce(proofJWT, expectedMethod, expectedURI, accessToken, "", maxSkew, replayCache, now)
}

// ValidateProofWithNonce verifies an ML-DSA-87 DPoP proof JWT, including nonce verification when expectedNonce is non-empty.
func ValidateProofWithNonce(
	proofJWT string,
	expectedMethod string,
	expectedURI string,
	accessToken string,
	expectedNonce string,
	maxSkew time.Duration,
	replayCache ReplayCache,
	now time.Time,
) (*DPoPPayload, *JWK, error) {
	return ValidateProofWithKeyResolver(proofJWT, expectedMethod, expectedURI, accessToken, expectedNonce, maxSkew, replayCache, now, nil)
}

// ValidateProofWithKeyResolver verifies either an embedded-JWK or kid-compact ML-DSA-87 DPoP proof JWT.
// Enforces the 16 KiB header ceiling and exact ML-DSA-87 byte lengths before signature verification.
func ValidateProofWithKeyResolver(
	proofJWT string,
	expectedMethod string,
	expectedURI string,
	accessToken string,
	expectedNonce string,
	maxSkew time.Duration,
	replayCache ReplayCache,
	now time.Time,
	resolver DPoPKeyResolver,
) (*DPoPPayload, *JWK, error) {
	parts, header, payloadBytes, sigBytes, err := decodeDPoPProofSegments(proofJWT)
	if err != nil {
		return nil, nil, err
	}

	pubKey, resolvedJWK, err := resolveDPoPPublicKey(header, resolver)
	if err != nil {
		return nil, nil, err
	}

	signingInput := parts[0] + "." + parts[1]
	if err := mldsa.Verify(pubKey, []byte(signingInput), sigBytes, nil); err != nil {
		return nil, nil, fmt.Errorf("%w: signature verification failed", ErrInvalidDPoPProof)
	}

	var payload DPoPPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, nil, fmt.Errorf("%w: malformed payload json: %w", ErrInvalidDPoPProof, err)
	}

	if err := verifyDPoPPayloadClaims(&payload, expectedMethod, expectedURI, accessToken, expectedNonce, maxSkew, replayCache, now); err != nil {
		return nil, nil, err
	}
	return &payload, &resolvedJWK, nil
}

func decodeDPoPProofSegments(proofJWT string) ([]string, DPoPHeader, []byte, []byte, error) {
	if len(proofJWT) > MaxDPoPHeaderBytes {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: got %d bytes", ErrDPoPProofTooLarge, len(proofJWT))
	}
	if strings.ContainsAny(proofJWT, "\r\n") {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: proof contains forbidden line breaks", ErrInvalidDPoPProof)
	}
	parts := strings.Split(proofJWT, ".")
	if len(parts) != 3 {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: expected 3 dot-separated segments", ErrInvalidDPoPProof)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: invalid base64 header: %w", ErrInvalidDPoPProof, err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: invalid base64 payload: %w", ErrInvalidDPoPProof, err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: invalid base64 signature: %w", ErrInvalidDPoPProof, err)
	}
	if len(sigBytes) != MLDSA87SignatureSize {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: invalid ML-DSA-87 signature length %d", ErrInvalidDPoPProof, len(sigBytes))
	}

	var header DPoPHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: malformed header json: %w", ErrInvalidDPoPProof, err)
	}
	if header.Typ != "dpop+jwt" {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: got typ '%s', expected 'dpop+jwt'", ErrInvalidDPoPProof, header.Typ)
	}
	if header.Alg != MLDSA87Algorithm {
		return nil, DPoPHeader{}, nil, nil, fmt.Errorf("%w: got alg '%s'", ErrUnsupportedAlgorithm, header.Alg)
	}
	return parts, header, payloadBytes, sigBytes, nil
}

func resolveDPoPPublicKey(header DPoPHeader, resolver DPoPKeyResolver) (*mldsa.PublicKey, JWK, error) {
	if header.JWK != nil {
		if header.JWK.Kty != "AKP" || header.JWK.Alg != MLDSA87Algorithm {
			return nil, JWK{}, fmt.Errorf("%w: got kty '%s' alg '%s'", ErrInvalidJWK, header.JWK.Kty, header.JWK.Alg)
		}
		if strings.ContainsAny(header.JWK.Pub, "\r\n") {
			return nil, JWK{}, fmt.Errorf("%w: public key contains line breaks", ErrInvalidJWK)
		}
		pubKeyBytes, err := base64.RawURLEncoding.DecodeString(header.JWK.Pub)
		if err != nil || len(pubKeyBytes) != MLDSA87PublicKeySize {
			return nil, JWK{}, fmt.Errorf("%w: invalid ML-DSA-87 public key length %d", ErrInvalidJWK, len(pubKeyBytes))
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubKeyBytes)
		if err != nil {
			return nil, JWK{}, fmt.Errorf("%w: malformed ML-DSA-87 public key: %w", ErrInvalidJWK, err)
		}
		resolvedJWK := *header.JWK
		if header.Kid != "" && subtle.ConstantTimeCompare([]byte(header.Kid), []byte(resolvedJWK.Thumbprint())) != 1 {
			return nil, JWK{}, fmt.Errorf("%w: header kid does not match embedded jwk thumbprint", ErrInvalidJWK)
		}
		return pk, resolvedJWK, nil
	}

	if header.Kid != "" && resolver != nil {
		pk, ok := resolver.ResolveDPoPKey(header.Kid)
		if !ok {
			return nil, JWK{}, fmt.Errorf("%w: unknown compact dpop kid '%s'", ErrInvalidJWK, header.Kid)
		}
		if pk == nil {
			return nil, JWK{}, fmt.Errorf("%w: resolved nil public key for kid", ErrInvalidJWK)
		}
		if pk.Parameters() != mldsa.MLDSA87() {
			return nil, JWK{}, fmt.Errorf("%w: resolved key is not ML-DSA-87", ErrUnsupportedAlgorithm)
		}
		resolvedJWK := JWK{
			Kty: "AKP",
			Alg: MLDSA87Algorithm,
			Pub: base64.RawURLEncoding.EncodeToString(pk.Bytes()),
		}
		if subtle.ConstantTimeCompare([]byte(header.Kid), []byte(resolvedJWK.Thumbprint())) != 1 {
			return nil, JWK{}, fmt.Errorf("%w: resolved key thumbprint mismatch", ErrInvalidJWK)
		}
		return pk, resolvedJWK, nil
	}

	return nil, JWK{}, fmt.Errorf("%w: missing jwk or resolvable kid", ErrInvalidJWK)
}

func verifyDPoPPayloadClaims(payload *DPoPPayload, expectedMethod, expectedURI, accessToken, expectedNonce string, maxSkew time.Duration, replayCache ReplayCache, now time.Time) error {
	if strings.TrimSpace(payload.JTI) == "" {
		return fmt.Errorf("%w: missing jti claim", ErrInvalidDPoPProof)
	}
	proofTime := time.Unix(payload.IAT, 0).UTC()
	diff := now.Sub(proofTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return fmt.Errorf("%w: proof time %s differs from now %s by %v (max allowed: %v)",
			ErrDPoPProofExpired, proofTime, now.UTC(), diff, maxSkew)
	}
	if expectedMethod != "" && !strings.EqualFold(payload.HTM, expectedMethod) {
		return fmt.Errorf("%w: got '%s', expected '%s'", ErrMethodMismatch, payload.HTM, expectedMethod)
	}
	if strings.TrimSpace(payload.HTU) == "" || expectedURI == "" || payload.HTU != expectedURI {
		return fmt.Errorf("%w: got '%s', expected '%s'", ErrURIMismatch, payload.HTU, expectedURI)
	}
	if accessToken != "" {
		expectedATH := ComputeATH(accessToken)
		if subtle.ConstantTimeCompare([]byte(payload.ATH), []byte(expectedATH)) != 1 {
			return fmt.Errorf("%w: got '%s', expected '%s'", ErrATHMismatch, payload.ATH, expectedATH)
		}
	}
	if expectedNonce != "" {
		if payload.Nonce == "" {
			return ErrDPoPNonceRequired
		}
		if subtle.ConstantTimeCompare([]byte(payload.Nonce), []byte(expectedNonce)) != 1 {
			return ErrDPoPNonceMismatch
		}
	}
	if replayCache != nil {
		if err := replayCache.CheckAndSet(payload.JTI, now.Add(maxSkew*2)); err != nil {
			if errors.Is(err, ErrReplayDetected) {
				return fmt.Errorf("%w: %s", ErrDPoPProofReplayed, payload.JTI)
			}
			return err
		}
	}
	return nil
}

package token

import (
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
)

const (
	// GrantTypeTokenExchange is the standard RFC 8693 token exchange grant identifier.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// TokenTypeAccessToken is the standard RFC 8693 token type identifier.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// DefaultExchangeURI is the canonical DPoP HTU endpoint for token exchange when not overridden.
	DefaultExchangeURI = "https://broker.local/token"
)

var (
	// ErrInvalidGrantType indicates non-RFC 8693 grant type.
	ErrInvalidGrantType = errors.New("unsupported grant type: expected urn:ietf:params:oauth:grant-type:token-exchange")
	// ErrInvalidTokenType indicates non-access token type.
	ErrInvalidTokenType = errors.New("unsupported token type: expected urn:ietf:params:oauth:token-type:access_token")
	// ErrMissingDPoPProof indicates required DPoP proof was omitted.
	ErrMissingDPoPProof = errors.New("missing mandatory dpop proof in exchange request")
	// ErrTTLTooLarge indicates requested TTL exceeds maximum permitted.
	ErrTTLTooLarge = errors.New("requested token TTL exceeds 60s maximum policy limit")
)

// TokenExchangeRequest encapsulates an RFC 8693 Token Exchange payload.
type TokenExchangeRequest struct {
	GrantType          string        `json:"grant_type"`
	SubjectToken       string        `json:"subject_token"`
	SubjectTokenType   string        `json:"subject_token_type"`
	RequestedTokenType string        `json:"requested_token_type,omitempty"`
	Subject            string        `json:"subject,omitempty"` // Child agent identity
	Audience           string        `json:"audience,omitempty"`
	Scope              []string      `json:"scope"`
	TTL                time.Duration `json:"ttl,omitempty"`
	DPoPProof          string        `json:"dpop_proof"`
	ParentDPoPProof    string        `json:"parent_dpop_proof,omitempty"` // Proves possession of parentToken.CNF.JKT when delegating to a distinct child key
	ExchangeURI        string        `json:"exchange_uri,omitempty"`      // For DPoP HTU validation
}

// TokenExchangeResponse represents an RFC 8693 Token Exchange response.
type TokenExchangeResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"` // "DPoP"
	ExpiresIn       int64  `json:"expires_in"` // Seconds
	Scope           string `json:"scope"`
}

// TokenBroker manages root token issuance and RFC 8693 Token Exchange with ML-DSA-87 DPoP binding.
type TokenBroker struct {
	brokerPrivKey *mldsa.PrivateKey
	brokerPubKey  *mldsa.PublicKey
	replayCache   ReplayCache
	keyResolver   DPoPKeyResolver
	issuer        string
	exchangeURI   string
	defaultTTL    time.Duration
}

// BrokerConfig holds configuration options for TokenBroker.
type BrokerConfig struct {
	PrivateKey  *mldsa.PrivateKey
	PublicKey   *mldsa.PublicKey
	ReplayCache ReplayCache
	KeyResolver DPoPKeyResolver
	Issuer      string
	ExchangeURI string
	DefaultTTL  time.Duration
}

// NewTokenBroker initializes a new TokenBroker instance.
func NewTokenBroker(cfg BrokerConfig) (*TokenBroker, error) {
	if cfg.PrivateKey == nil || cfg.PublicKey == nil {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, fmt.Errorf("failed to generate ML-DSA-87 broker root key: %w", err)
		}
		cfg.PrivateKey = priv
		cfg.PublicKey = priv.PublicKey()
	}
	if cfg.PrivateKey.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: broker private key must be ML-DSA-87", ErrUnsupportedAlgorithm)
	}
	if cfg.PublicKey.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: broker public key must be ML-DSA-87", ErrUnsupportedAlgorithm)
	}

	if cfg.ReplayCache == nil {
		cfg.ReplayCache = NewMemoryReplayCache()
	}

	if cfg.Issuer == "" {
		cfg.Issuer = DefaultIssuer
	}

	if cfg.DefaultTTL == 0 {
		cfg.DefaultTTL = DefaultTTL
	}

	return &TokenBroker{
		brokerPrivKey: cfg.PrivateKey,
		brokerPubKey:  cfg.PublicKey,
		replayCache:   cfg.ReplayCache,
		keyResolver:   cfg.KeyResolver,
		issuer:        cfg.Issuer,
		exchangeURI:   strings.TrimSpace(cfg.ExchangeURI),
		defaultTTL:    cfg.DefaultTTL,
	}, nil
}

// PublicKey returns the broker's ML-DSA-87 public key for signature verification.
func (b *TokenBroker) PublicKey() *mldsa.PublicKey {
	return b.brokerPubKey
}

// PrivateKey returns the broker's ML-DSA-87 private key for signing.
func (b *TokenBroker) PrivateKey() *mldsa.PrivateKey {
	return b.brokerPrivKey
}

// ReplayCache returns the underlying replay cache.
func (b *TokenBroker) ReplayCache() ReplayCache {
	return b.replayCache
}

// RootTokenRequest contains parameters to issue an initial root parent token.
type RootTokenRequest struct {
	Subject        string
	SessionID      string
	Audience       string
	Scopes         []string
	TTL            time.Duration
	DPoPThumbprint string
}

// IssueRootToken issues a new root-level task token bound to a client DPoP key.
func (b *TokenBroker) IssueRootToken(ctx context.Context, req RootTokenRequest) (*TaskToken, string, error) {
	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	default:
	}

	if req.DPoPThumbprint == "" {
		return nil, "", errors.New("dpop thumbprint is required for token binding")
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = b.defaultTTL
	}
	if ttl > MaxAllowedTTL {
		return nil, "", fmt.Errorf("%w: %v > %v", ErrTTLTooLarge, ttl, MaxAllowedTTL)
	}

	scopeSet, err := attenuation.NewScopeSet(req.Scopes...)
	if err != nil {
		return nil, "", fmt.Errorf("invalid root scopes: %w", err)
	}

	jti, err := GenerateRandomJTI()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate token jti: %w", err)
	}

	now := time.Now().UTC()
	aud := req.Audience
	if aud == "" {
		aud = DefaultAudience
	}

	token := &TaskToken{
		JTI:       jti,
		Issuer:    b.issuer,
		Subject:   req.Subject,
		SessionID: req.SessionID,
		Audience:  aud,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		Scope:     scopeSet.Strings(),
		CNF:       CNF{JKT: req.DPoPThumbprint},
		Depth:     1,
	}

	signed, err := token.Sign(b.brokerPrivKey)
	if err != nil {
		return nil, "", fmt.Errorf("failed to sign root token: %w", err)
	}

	return token, signed, nil
}

// ExchangeToken processes an RFC 8693 Token Exchange request, enforcing:
// 1. DPoP proof validation from the requesting child agent (with pinned/non-empty HTU)
// 2. Parent token signature & expiration check (30s TTL)
// 3. Proof-of-Possession of parentToken.CNF.JKT (preventing stolen SubjectToken bearer replay)
// 4. Strict scope attenuation: ChildScope = ParentScope ∩ RequestedScope (superset denied)
// 5. Monotonic expiration clamping: childToken.ExpiresAt <= parentToken.ExpiresAt
// 6. Token binding to child's ephemeral DPoP thumbprint
func (b *TokenBroker) ExchangeToken(ctx context.Context, req TokenExchangeRequest) (*TokenExchangeResponse, *TaskToken, error) {
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	default:
	}

	if req.GrantType != GrantTypeTokenExchange {
		return nil, nil, fmt.Errorf("%w: got '%s'", ErrInvalidGrantType, req.GrantType)
	}
	if req.SubjectTokenType != TokenTypeAccessToken {
		return nil, nil, fmt.Errorf("%w: got '%s'", ErrInvalidTokenType, req.SubjectTokenType)
	}
	if req.DPoPProof == "" {
		return nil, nil, ErrMissingDPoPProof
	}

	now := time.Now().UTC()
	expectedURI, err := b.resolveExchangeURI(req.ExchangeURI)
	if err != nil {
		return nil, nil, err
	}

	dpopPayload, dpopJWK, err := ValidateProofWithKeyResolver(
		req.DPoPProof, "POST", expectedURI, "", "", 30*time.Second, b.replayCache, now, b.keyResolver,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("dpop proof verification failed: %w", err)
	}
	childDPoPThumbprint := dpopJWK.Thumbprint()

	parentToken, err := ParseAndVerifyToken(req.SubjectToken, b.brokerPubKey, now)
	if err != nil {
		return nil, nil, fmt.Errorf("subject token verification failed: %w", err)
	}
	if err := b.verifyParentDPoPBinding(parentToken, req, expectedURI, dpopPayload, childDPoPThumbprint, now); err != nil {
		return nil, nil, err
	}
	if parentToken.Depth >= attenuation.MaxDelegationDepth {
		return nil, nil, fmt.Errorf("%w: current depth %d", attenuation.ErrMaxDepthExceeded, parentToken.Depth)
	}

	return b.mintAttenuatedChildToken(parentToken, req, childDPoPThumbprint, now)
}

func (b *TokenBroker) resolveExchangeURI(reqURI string) (string, error) {
	if b.exchangeURI != "" {
		if reqURI != "" && reqURI != b.exchangeURI {
			return "", fmt.Errorf("%w: got exchange_uri '%s', expected '%s'", ErrURIMismatch, reqURI, b.exchangeURI)
		}
		return b.exchangeURI, nil
	}
	if trimmed := strings.TrimSpace(reqURI); trimmed != "" {
		return trimmed, nil
	}
	return DefaultExchangeURI, nil
}

func (b *TokenBroker) verifyParentDPoPBinding(parentToken *TaskToken, req TokenExchangeRequest, expectedURI string, dpopPayload *DPoPPayload, childThumbprint string, now time.Time) error {
	if parentToken.CNF.JKT == "" {
		return nil
	}
	if req.ParentDPoPProof != "" {
		_, parentJWK, err := ValidateProofWithKeyResolver(
			req.ParentDPoPProof, "POST", expectedURI, req.SubjectToken, "", 30*time.Second, b.replayCache, now, b.keyResolver,
		)
		if err != nil {
			return fmt.Errorf("parent dpop proof verification failed: %w", err)
		}
		if !parentToken.VerifyDPoPBinding(parentJWK.Thumbprint()) {
			return fmt.Errorf("%w: parent dpop proof key does not match subject_token cnf.jkt", ErrDPoPBindingMismatch)
		}
		return nil
	}
	if !parentToken.VerifyDPoPBinding(childThumbprint) {
		return fmt.Errorf("%w: missing parent dpop proof for subject_token bound to cnf.jkt", ErrDPoPBindingMismatch)
	}
	if dpopPayload.ATH != "" && dpopPayload.ATH != ComputeATH(req.SubjectToken) {
		return ErrATHMismatch
	}
	return nil
}

func (b *TokenBroker) mintAttenuatedChildToken(parentToken *TaskToken, req TokenExchangeRequest, childDPoPThumbprint string, now time.Time) (*TokenExchangeResponse, *TaskToken, error) {
	parentScopeSet, err := parentToken.ScopeSet()
	if err != nil {
		return nil, nil, fmt.Errorf("failed parsing parent scopes: %w", err)
	}
	requestedScopeSet, err := attenuation.NewScopeSet(req.Scope...)
	if err != nil {
		return nil, nil, fmt.Errorf("failed parsing requested scopes: %w", err)
	}
	attenuatedScopeSet, err := attenuation.Attenuate(parentScopeSet, requestedScopeSet)
	if err != nil {
		return nil, nil, fmt.Errorf("attenuation denied: %w", err)
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = b.defaultTTL
	}
	if ttl > MaxAllowedTTL {
		return nil, nil, fmt.Errorf("%w: %v > %v", ErrTTLTooLarge, ttl, MaxAllowedTTL)
	}
	childExpiresAt := now.Add(ttl).Unix()
	if childExpiresAt > parentToken.ExpiresAt {
		childExpiresAt = parentToken.ExpiresAt
	}
	if childExpiresAt <= now.Unix() {
		return nil, nil, ErrExpiredToken
	}

	childJTI, err := GenerateRandomJTI()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate child token jti: %w", err)
	}
	childSubject := req.Subject
	if childSubject == "" {
		childSubject = fmt.Sprintf("%s:delegated:%s", parentToken.Subject, childJTI[:8])
	}
	childAudience := req.Audience
	if childAudience == "" {
		childAudience = parentToken.Audience
	}

	childToken := &TaskToken{
		JTI: childJTI, Issuer: b.issuer, Subject: childSubject, SessionID: parentToken.SessionID,
		Audience: childAudience, IssuedAt: now.Unix(), ExpiresAt: childExpiresAt,
		Scope: attenuatedScopeSet.Strings(), CNF: CNF{JKT: childDPoPThumbprint},
		ParentTokenID: parentToken.JTI, Depth: parentToken.Depth + 1,
	}
	signedChildToken, err := childToken.Sign(b.brokerPrivKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to sign child token: %w", err)
	}
	return &TokenExchangeResponse{
		AccessToken:     signedChildToken,
		IssuedTokenType: TokenTypeAccessToken,
		TokenType:       "DPoP",
		ExpiresIn:       childExpiresAt - now.Unix(),
		Scope:           strings.Join(attenuatedScopeSet.Strings(), " "),
	}, childToken, nil
}

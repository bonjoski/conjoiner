package mcp

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/containment"
	"github.com/bonjoski/conjoiner/pkg/ledger"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/kit/redact"
)

const (
	// DefaultMaxMessageSize bounds MCP JSON-RPC line frames to 4 MiB by default.
	DefaultMaxMessageSize int64 = 4 * 1024 * 1024
)

var (
	// ErrMissingTargetCommand indicates no command was specified to run.
	ErrMissingTargetCommand = errors.New("missing target command to execute")
	// ErrMissingAuthorization indicates neither explicit AllowedScopes nor a valid Token was configured.
	ErrMissingAuthorization = errors.New("missing authorization: explicit AllowedScopes or verified Token is required")
	// ErrInvalidShimToken indicates the configured MCP task token failed cryptographic verification.
	ErrInvalidShimToken = errors.New("invalid or unverified MCP task token")
)

// Config configures the transparent MCP transport shim.
type Config struct {
	TargetCommand           string
	TargetArgs              []string
	AllowedScopes           []string
	AllowedMCPTools         []string
	Token                   string
	BrokerPubKey            *mldsa.PublicKey
	DPoPKeyResolver         token.DPoPKeyResolver
	MaxMessageSize          int64
	ScrubSecrets            bool
	EnableTaintGate         bool
	SessionID               string
	TaintGate               TaintGate
	RequireHardwarePresence bool
	PresenceChecker         PresenceChecker
	WorkflowManifest        *attenuation.WorkflowManifest
	WorkflowManifestPath    string
	EnforceWorkflowManifest bool
	AuditLogPath            string
	RevocationStore         token.RevocationStore
	CorrelationJTI          string
	RequireSessionNonce     bool
	NonceTracker            *token.SessionNonceTracker
	Ledger                  ledger.Ledger
	WorkspaceRoot           string
	PathValidator           containment.InodeValidator
	RequireDPoP             bool
	DPoPReplayCache         token.ReplayCache
	DPoPMaxSkew             time.Duration
	UBMCPv1Errors           bool
	CanaryManifestPath      string
	ArgusSocketPath         string
	SchemaPinStore          *PinStore
	SchemaPinsPath          string
	ServerID                string
	EnforceSchemaPins       bool
}

// LogValue redacts the shim token when logging Config via slog.
func (c Config) LogValue() slog.Value {
	tokAttr := slog.String("token", "")
	if c.Token != "" {
		tokAttr = slog.Any("token", redact.NewSecret(c.Token))
	}
	return slog.GroupValue(
		slog.String("target_command", c.TargetCommand),
		slog.String("session_id", c.SessionID),
		slog.String("server_id", c.ServerID),
		tokAttr,
	)
}

// TransportShim coordinates bidirectional streaming JSON-RPC inspection.
type TransportShim struct {
	cfg                   Config
	shimToken             redact.Secret[string]
	scopeSet              attenuation.ScopeSet
	parentScopeSet        attenuation.ScopeSet
	workflowManifest      *attenuation.WorkflowManifest
	presenceChecker       PresenceChecker
	verifiedToken         *token.TaskToken
	revocationStore       token.RevocationStore
	activeCorrelationJTI  string
	pendingCorrelationJTI map[string]string
	sanitizer             *Sanitizer
	canaryGuard           *CanaryGuard
	taintGate             TaintGate
	nonceTracker          *token.SessionNonceTracker
	ledger                ledger.Ledger
	workspaceRoot         string
	pathValidator         containment.InodeValidator
	dpopReplayCache       token.ReplayCache
	dpopMaxSkew           time.Duration
	ubMCPv1Errors         bool
	lastSIRID             string
	pendingSIRID          map[string]string
	pinStore              *PinStore
	ctxMu                 sync.RWMutex
	runCtx                context.Context
	nextRunID             uint64
	activeRuns            []activeRunEntry
	pendingMu             sync.Mutex
	pending               map[string]string // maps request ID string to method name
}

type activeRunEntry struct {
	id  uint64
	ctx context.Context
}

func (s *TransportShim) lifecycleCtx() context.Context {
	s.ctxMu.RLock()
	ctx := s.runCtx
	s.ctxMu.RUnlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func resolveAmbientBrokerPubKey() *mldsa.PublicKey {
	if pubB64 := strings.TrimSpace(os.Getenv("CONJOINER_BROKER_PUBKEY")); pubB64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(pubB64); err == nil && len(raw) == token.MLDSA87PublicKeySize {
			if pub, keyErr := mldsa.NewPublicKey(mldsa.MLDSA87(), raw); keyErr == nil {
				return pub
			}
		}
	}
	if privB64 := strings.TrimSpace(os.Getenv("CONJOINER_ROOT_KEY")); privB64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(privB64); err == nil && len(raw) == token.MLDSA87SeedSize {
			defer clear(raw)
			if priv, keyErr := mldsa.NewPrivateKey(mldsa.MLDSA87(), raw); keyErr == nil {
				return priv.PublicKey()
			}
		}
	}
	return nil
}

func filterNonEmptyScopes(in []string) []string {
	var out []string
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// NewTransportShim constructs a verified MCP transport shim.
func NewTransportShim(cfg Config) (*TransportShim, error) {
	if strings.TrimSpace(cfg.TargetCommand) == "" {
		return nil, ErrMissingTargetCommand
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxMessageSize
	}

	rawScopes := resolveShimRawScopes(cfg.AllowedScopes)
	shimToken := redact.NewSecret(resolveShimTokenString(cfg.Token))
	cfg.Token = ""
	cfg.SessionID = resolveShimSessionID(cfg.SessionID)

	scopeSet, verifiedToken, err := resolveShimScopeAndToken(cfg, shimToken, rawScopes)
	if err != nil {
		return nil, err
	}
	parentScopeSet := scopeSet

	wm, scopeSet, err := resolveShimWorkflowManifest(cfg, parentScopeSet)
	if err != nil {
		return nil, err
	}

	canaryGuard, pinStore, err := resolveShimGuardStores(cfg)
	if err != nil {
		return nil, err
	}

	tg := cfg.TaintGate
	if cfg.EnableTaintGate && tg == nil {
		tg = NewDefaultTaintGate()
	}
	presenceChecker := cfg.PresenceChecker
	if cfg.RequireHardwarePresence && presenceChecker == nil {
		presenceChecker = NewDefaultPresenceChecker()
	}
	revStore := cfg.RevocationStore
	if revStore == nil {
		revStore = token.DefaultRevocationStore
	}
	corrJTI := cfg.CorrelationJTI
	if corrJTI == "" && verifiedToken != nil {
		corrJTI = verifiedToken.JTI
	}
	nonceTracker := cfg.NonceTracker
	if nonceTracker == nil {
		nonceTracker = token.NewSessionNonceTracker(token.NewMemoryReplayCache(), 60*time.Second)
	}
	wsRoot := strings.TrimSpace(cfg.WorkspaceRoot)
	pathVal := cfg.PathValidator
	if wsRoot != "" && pathVal == nil {
		pathVal = containment.NewStrictPathValidator()
	}
	dpopCache := cfg.DPoPReplayCache
	if dpopCache == nil {
		dpopCache = token.NewMemoryReplayCache()
	}
	dpopSkew := cfg.DPoPMaxSkew
	if dpopSkew <= 0 {
		dpopSkew = 30 * time.Second
	}
	ubMCPv1 := cfg.UBMCPv1Errors || cfg.Ledger != nil || wsRoot != "" || cfg.RequireDPoP || pinStore != nil

	if cfg.AllowedMCPTools != nil {
		cloned := make([]string, len(cfg.AllowedMCPTools))
		copy(cloned, cfg.AllowedMCPTools)
		cfg.AllowedMCPTools = cloned
	}

	return &TransportShim{
		cfg:                   cfg,
		shimToken:             shimToken,
		scopeSet:              scopeSet,
		parentScopeSet:        parentScopeSet,
		workflowManifest:      wm,
		presenceChecker:       presenceChecker,
		verifiedToken:         verifiedToken,
		revocationStore:       revStore,
		activeCorrelationJTI:  corrJTI,
		pendingCorrelationJTI: make(map[string]string),
		sanitizer:             NewSanitizer(),
		canaryGuard:           canaryGuard,
		taintGate:             tg,
		nonceTracker:          nonceTracker,
		ledger:                cfg.Ledger,
		workspaceRoot:         wsRoot,
		pathValidator:         pathVal,
		dpopReplayCache:       dpopCache,
		dpopMaxSkew:           dpopSkew,
		ubMCPv1Errors:         ubMCPv1,
		pendingSIRID:          make(map[string]string),
		pinStore:              pinStore,
		pending:               make(map[string]string),
	}, nil
}

func resolveShimRawScopes(allowed []string) []string {
	rawScopes := filterNonEmptyScopes(allowed)
	if len(rawScopes) == 0 {
		if envScopes := strings.TrimSpace(os.Getenv("CONJOINER_SCOPES")); envScopes != "" {
			rawScopes = filterNonEmptyScopes(strings.Split(envScopes, ","))
		}
	}
	return rawScopes
}

func resolveShimTokenString(tok string) string {
	// Fail-closed: always load CONJOINER_TOKEN when cfg.Token is empty, even if explicit
	// AllowedScopes/CONJOINER_SCOPES are also set, so explicit flags can only narrow
	// (TokenScope ∩ FlagScope) and can never bypass an ambient TaskToken ceiling.
	tokStr := strings.TrimSpace(tok)
	if tokStr == "" {
		tokStr = strings.TrimSpace(os.Getenv("CONJOINER_TOKEN"))
	}
	return tokStr
}

func resolveShimSessionID(sess string) string {
	// Resolve active session ID before token verification so session-bound tokens are
	// fail-closed against CONJOINER_SESSION_ID / FABRIAL_SESSION_ID mismatches.
	activeSess := strings.TrimSpace(sess)
	if activeSess == "" {
		activeSess = strings.TrimSpace(os.Getenv("CONJOINER_SESSION_ID"))
	}
	if activeSess == "" {
		activeSess = strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID"))
	}
	return activeSess
}

func resolveShimScopeAndToken(cfg Config, shimToken redact.Secret[string], rawScopes []string) (attenuation.ScopeSet, *token.TaskToken, error) {
	if shimToken.IsEmpty() {
		// CNJ-03: Never default to allow-all wildcard "*" when neither AllowedScopes nor Token is configured
		if len(rawScopes) == 0 {
			return attenuation.ScopeSet{}, nil, ErrMissingAuthorization
		}
		scopeSet, err := attenuation.NewScopeSet(rawScopes...)
		if err != nil {
			return attenuation.ScopeSet{}, nil, fmt.Errorf("invalid scopes: %w", err)
		}
		if scopeSet.IsEmpty() {
			return attenuation.ScopeSet{}, nil, ErrMissingAuthorization
		}
		return scopeSet, nil, nil
	}

	pubKey := cfg.BrokerPubKey
	if pubKey == nil || pubKey.Parameters() != mldsa.MLDSA87() {
		pubKey = resolveAmbientBrokerPubKey()
	}
	if pubKey == nil || pubKey.Parameters() != mldsa.MLDSA87() {
		return attenuation.ScopeSet{}, nil, fmt.Errorf("%w: ML-DSA-87 broker public key is required to verify token", ErrInvalidShimToken)
	}

	parsedTok, err := token.ParseAndVerifyToken(shimToken.Reveal(), pubKey, time.Now().UTC())
	if err != nil {
		return attenuation.ScopeSet{}, nil, fmt.Errorf("%w: %w", ErrInvalidShimToken, err)
	}
	if cfg.SessionID != "" && parsedTok.SessionID != "" && parsedTok.SessionID != cfg.SessionID {
		return attenuation.ScopeSet{}, nil, fmt.Errorf("%w: token session %q does not match active session %q", ErrInvalidShimToken, parsedTok.SessionID, cfg.SessionID)
	}
	tokScopes, err := parsedTok.ScopeSet()
	if err != nil || tokScopes.IsEmpty() {
		return attenuation.ScopeSet{}, nil, fmt.Errorf("%w: token contains no valid capability scopes", ErrInvalidShimToken)
	}

	if len(rawScopes) == 0 {
		return tokScopes, parsedTok, nil
	}
	explicitSet, err := attenuation.NewScopeSet(rawScopes...)
	if err != nil {
		return attenuation.ScopeSet{}, nil, fmt.Errorf("invalid explicit scopes: %w", err)
	}
	scopeSet := attenuation.Intersect(tokScopes, explicitSet)
	if scopeSet.IsEmpty() {
		return attenuation.ScopeSet{}, nil, fmt.Errorf("%w: explicit scopes have empty intersection with token scopes", ErrMissingAuthorization)
	}
	return scopeSet, parsedTok, nil
}

func resolveShimWorkflowManifest(cfg Config, parentScopeSet attenuation.ScopeSet) (*attenuation.WorkflowManifest, attenuation.ScopeSet, error) {
	if cfg.EnforceWorkflowManifest && cfg.WorkflowManifest == nil && strings.TrimSpace(cfg.WorkflowManifestPath) == "" {
		return nil, attenuation.ScopeSet{}, attenuation.ErrManifestRequired
	}

	wm := cfg.WorkflowManifest
	if wm == nil && strings.TrimSpace(cfg.WorkflowManifestPath) != "" {
		loaded, err := attenuation.LoadWorkflowManifest(cfg.WorkflowManifestPath)
		if err != nil {
			return nil, attenuation.ScopeSet{}, fmt.Errorf("failed loading workflow manifest: %w", err)
		}
		wm = loaded
	}
	if wm == nil {
		return nil, parentScopeSet, nil
	}
	effective, err := wm.EffectiveScope(parentScopeSet)
	if err != nil {
		return nil, attenuation.ScopeSet{}, fmt.Errorf("failed evaluating workflow scope attenuation: %w", err)
	}
	if effective.IsEmpty() {
		return nil, attenuation.ScopeSet{}, fmt.Errorf("%w: workflow manifest permitted scopes have empty intersection with parent scopes", ErrMissingAuthorization)
	}
	return wm, effective, nil
}

func resolveShimGuardStores(cfg Config) (*CanaryGuard, *PinStore, error) {
	manifestPath := strings.TrimSpace(cfg.CanaryManifestPath)
	if manifestPath == "" {
		manifestPath = strings.TrimSpace(os.Getenv(EnvAirlockCanaryManifest))
	}
	var canaryGuard *CanaryGuard
	if manifestPath != "" {
		loadedGuard, err := LoadCanaryGuard(manifestPath, cfg.ArgusSocketPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed loading canary manifest: %w", err)
		}
		canaryGuard = loadedGuard
	}

	serverID := strings.TrimSpace(cfg.ServerID)
	if serverID == "" {
		serverID = strings.TrimSpace(os.Getenv("CONJOINER_MCP_SERVER_ID"))
	}

	pinStore := cfg.SchemaPinStore
	if pinStore == nil {
		pinsPath := strings.TrimSpace(cfg.SchemaPinsPath)
		if pinsPath == "" {
			pinsPath = strings.TrimSpace(os.Getenv("CONJOINER_MCP_PINS_FILE"))
		}
		if pinsPath != "" {
			loadedPins, err := LoadPinStore(pinsPath, serverID)
			if err != nil && serverID == "" {
				if fallbackID := filepath.Base(strings.TrimSpace(cfg.TargetCommand)); fallbackID != "" {
					if retryPins, retryErr := LoadPinStore(pinsPath, fallbackID); retryErr == nil {
						loadedPins, err = retryPins, nil
					}
				}
			}
			if err != nil {
				return nil, nil, fmt.Errorf("failed loading MCP schema pins: %w", err)
			}
			pinStore = loadedPins
		}
	}
	if cfg.EnforceSchemaPins && pinStore == nil {
		return nil, nil, fmt.Errorf("%w: schema pin store required when EnforceSchemaPins is enabled", ErrInvalidPinConfig)
	}
	return canaryGuard, pinStore, nil
}

// ActiveCorrelationJTI returns the currently tracked correlation JTI.
func (s *TransportShim) ActiveCorrelationJTI() string {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	return s.activeCorrelationJTI
}

// LastSIRID returns the most recently issued Conjoiner SIR ID formatted for BLPR-v1 lineage.
func (s *TransportShim) LastSIRID() string {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	return s.lastSIRID
}

func (s *TransportShim) resolveSessionID() string {
	if s.verifiedToken != nil && strings.TrimSpace(s.verifiedToken.SessionID) != "" {
		return strings.TrimSpace(s.verifiedToken.SessionID)
	}
	if strings.TrimSpace(s.cfg.SessionID) != "" {
		return strings.TrimSpace(s.cfg.SessionID)
	}
	if fab := strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID")); fab != "" {
		return fab
	}
	return ""
}

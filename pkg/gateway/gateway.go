package gateway

import (
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/ledger"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/kit/redact"
)

// ToolInvocationRequest represents the deterministic execution request.
type ToolInvocationRequest struct {
	Token            string                        `json:"token"`
	DPoPProof        string                        `json:"dpop_proof"`
	ToolName         string                        `json:"tool"`
	Action           string                        `json:"action"`
	Resource         string                        `json:"resource"`
	Arguments        []string                      `json:"arguments"`
	Headers          map[string]string             `json:"headers,omitempty"`
	SessionID        string                        `json:"session_id,omitempty"`
	Nonce            string                        `json:"nonce,omitempty"`
	WorkflowManifest *attenuation.WorkflowManifest `json:"workflow_manifest,omitempty"`
}

// ToolInvocationResponse returns sanitized output from the tool execution.
type ToolInvocationResponse struct {
	ExecutionID    string                      `json:"execution_id"`
	Result         *ExecutionResult            `json:"result,omitempty"`
	Receipt        *ledger.SignedIntentReceipt `json:"receipt,omitempty"`
	Headers        map[string]string           `json:"headers,omitempty"`
	CorrelationJTI string                      `json:"correlation_jti,omitempty"`
	Error          string                      `json:"error,omitempty"`
}

// LogValue redacts token, DPoP proof, and header values when logging ToolInvocationRequest via slog.
func (r ToolInvocationRequest) LogValue() slog.Value {
	tokAttr := slog.String("token", "")
	if r.Token != "" {
		tokAttr = slog.Any("token", redact.NewSecret(r.Token))
	}
	dpopAttr := slog.String("dpop_proof", "")
	if r.DPoPProof != "" {
		dpopAttr = slog.Any("dpop_proof", redact.NewSecret(r.DPoPProof))
	}
	return slog.GroupValue(
		slog.String("tool", r.ToolName),
		slog.String("action", r.Action),
		slog.String("resource", r.Resource),
		slog.String("session_id", r.SessionID),
		slog.Int("header_count", len(r.Headers)),
		tokAttr,
		dpopAttr,
	)
}

var (
	// ErrTokenRevoked indicates the task token, session, or subject has been explicitly revoked.
	ErrTokenRevoked = errors.New("task token or session has been revoked")
)

// Gateway intercepts and deterministically authorizes tool requests.
type Gateway struct {
	brokerPubKey        *mldsa.PublicKey
	replayCache         token.ReplayCache
	dpopKeyResolver     token.DPoPKeyResolver
	revocationStore     token.RevocationStore
	policyEngine        PolicyEngine
	executor            ToolExecutor
	ledger              ledger.Ledger
	workflowManifest    *attenuation.WorkflowManifest
	nonceTracker        *token.SessionNonceTracker
	requireSessionNonce bool
}

// GatewayConfig defines dependencies for constructing a Gateway.
type GatewayConfig struct {
	BrokerPubKey        *mldsa.PublicKey
	ReplayCache         token.ReplayCache
	DPoPKeyResolver     token.DPoPKeyResolver
	RevocationStore     token.RevocationStore
	PolicyEngine        PolicyEngine
	Executor            ToolExecutor
	Ledger              ledger.Ledger
	WorkflowManifest    *attenuation.WorkflowManifest
	NonceTracker        *token.SessionNonceTracker
	RequireSessionNonce bool
}

// NewGateway constructs a new Policy Gateway instance.
func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	if cfg.BrokerPubKey == nil {
		return nil, errors.New("broker public key is required for gateway")
	}
	if cfg.BrokerPubKey.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("broker public key must use ML-DSA-87")
	}
	if cfg.ReplayCache == nil {
		cfg.ReplayCache = token.NewMemoryReplayCache()
	}
	if cfg.RevocationStore == nil {
		cfg.RevocationStore = token.NewMemoryRevocationStore()
	}
	if cfg.PolicyEngine == nil {
		cfg.PolicyEngine = NewDeterministicPolicyEngine()
	}
	if cfg.Executor == nil {
		return nil, errors.New("tool executor is required for gateway")
	}
	if cfg.Ledger == nil {
		var err error
		cfg.Ledger, err = ledger.NewEngine(ledger.Config{InMemory: true})
		if err != nil {
			return nil, fmt.Errorf("failed initializing default ledger: %w", err)
		}
	}
	if cfg.NonceTracker == nil {
		cfg.NonceTracker = token.NewSessionNonceTracker(cfg.ReplayCache, 60*time.Second)
	}

	return &Gateway{
		brokerPubKey:        cfg.BrokerPubKey,
		replayCache:         cfg.ReplayCache,
		dpopKeyResolver:     cfg.DPoPKeyResolver,
		revocationStore:     cfg.RevocationStore,
		policyEngine:        cfg.PolicyEngine,
		executor:            cfg.Executor,
		ledger:              cfg.Ledger,
		workflowManifest:    cfg.WorkflowManifest,
		nonceTracker:        cfg.NonceTracker,
		requireSessionNonce: cfg.RequireSessionNonce,
	}, nil
}

// RevocationStore returns the underlying RevocationStore.
func (g *Gateway) RevocationStore() token.RevocationStore {
	return g.revocationStore
}

// Ledger returns the underlying Cryptographic Intent Ledger.
func (g *Gateway) Ledger() ledger.Ledger {
	return g.ledger
}

// Execute intercepts, verifies cryptographic claims, evaluates policy, and executes the tool.
// This enforces NIST Tenet #8: separation of probabilistic reasoning from deterministic tool execution.
// The downstream credentials are never passed to the caller; Conjoiner performs the execution atomically.
func (g *Gateway) Execute(ctx context.Context, req ToolInvocationRequest) (*ToolInvocationResponse, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	execID, err := token.GenerateRandomJTI()
	if err != nil {
		return nil, fmt.Errorf("failed to generate execution ID: %w", err)
	}

	now := time.Now().UTC()

	tok, sessionID, dpopSig, err := g.verifyInvocationTokenAndDPoP(req, now)
	if err != nil {
		return nil, err
	}
	mandateSig := extractJWTSignature(req.Token)

	if aErr := g.authorizeWorkflowManifest(ctx, req, tok, sessionID, mandateSig, dpopSig); aErr != nil {
		return nil, aErr
	}

	execCtx := ExecutionContext{
		ToolName:  req.ToolName,
		Action:    req.Action,
		Resource:  req.Resource,
		Arguments: req.Arguments,
	}
	if pErr := g.evaluatePolicyWithRejection(ctx, tok, execCtx, req, sessionID, mandateSig, dpopSig); pErr != nil {
		return nil, pErr
	}

	receipt, err := g.ledger.Record(ctx, ledger.IntentRecord{
		SessionID:        sessionID,
		AgentIdentity:    tok.Subject,
		ToolName:         req.ToolName,
		Action:           req.Action,
		Resource:         req.Resource,
		Arguments:        req.Arguments,
		MandateSignature: mandateSig,
		DPoPSignature:    dpopSig,
		Verdict:          ledger.VerdictAllow,
	})
	if err != nil {
		return nil, fmt.Errorf("failed recording intent receipt in ledger: %w", err)
	}

	result, err := g.executor.Execute(ctx, execCtx)
	if err != nil {
		return nil, fmt.Errorf("tool execution failed: %w", err)
	}
	return buildInvocationResponse(execID, tok, req, result, receipt), nil
}

func (g *Gateway) verifyInvocationTokenAndDPoP(req ToolInvocationRequest, now time.Time) (*token.TaskToken, string, string, error) {
	tok, err := token.ParseAndVerifyToken(req.Token, g.brokerPubKey, now)
	if err != nil {
		return nil, "", "", fmt.Errorf("token verification failed: %w", err)
	}
	if g.revocationStore != nil && g.revocationStore.IsRevoked(tok.JTI, tok.SessionID, tok.Subject) {
		return nil, "", "", ErrTokenRevoked
	}

	// CNJ-06: Bind audit SessionID strictly to authenticated signed token claims (sid -> sub -> jti).
	sessionID := strings.TrimSpace(tok.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(tok.Subject)
	}
	if sessionID == "" {
		sessionID = strings.TrimSpace(tok.JTI)
	}
	sessionID = ledger.SanitizeSessionID(sessionID)

	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" && req.Headers != nil {
		if hNonce := req.Headers["DPoP-Nonce"]; hNonce != "" {
			nonce = strings.TrimSpace(hNonce)
		} else if hNonce := req.Headers["X-Session-Nonce"]; hNonce != "" {
			nonce = strings.TrimSpace(hNonce)
		}
	}
	if g.requireSessionNonce && nonce == "" {
		return nil, "", "", fmt.Errorf("session-bound nonce is required for tool invocation: %w", token.ErrMissingSessionNonce)
	}
	if nonce != "" && g.nonceTracker != nil {
		if nErr := g.nonceTracker.ValidateAndConsume(sessionID, nonce); nErr != nil {
			return nil, "", "", fmt.Errorf("session-bound nonce validation failed: %w", nErr)
		}
	}

	expectedURI := fmt.Sprintf("tool://%s", req.ToolName)
	_, dpopJWK, err := token.ValidateProofWithKeyResolver(
		req.DPoPProof, "EXEC", expectedURI, req.Token, nonce,
		30*time.Second, g.replayCache, now, g.dpopKeyResolver,
	)
	if err != nil {
		return nil, "", "", fmt.Errorf("dpop proof validation failed: %w", err)
	}
	if !tok.VerifyDPoPBinding(dpopJWK.Thumbprint()) {
		return nil, "", "", token.ErrDPoPBindingMismatch
	}
	return tok, sessionID, extractJWTSignature(req.DPoPProof), nil
}

func (g *Gateway) authorizeWorkflowManifest(ctx context.Context, req ToolInvocationRequest, tok *token.TaskToken, sessionID, mandateSig, dpopSig string) error {
	activeManifest := req.WorkflowManifest
	if activeManifest == nil {
		activeManifest = g.workflowManifest
	}
	if activeManifest == nil {
		return nil
	}
	tokenScopes, err := tok.ScopeSet()
	if err != nil {
		return fmt.Errorf("failed parsing token scopes for workflow attenuation: %w", err)
	}

	candidateScopes := extractGatewayCandidateScopes(req)
	var authErr error
	hasMutating := false
	for _, cand := range candidateScopes {
		if attenuation.IsStateMutating(cand) {
			hasMutating = true
			if err := activeManifest.AuthorizeOperation(tokenScopes, cand); err != nil {
				authErr = err
				break
			}
		}
	}
	if !hasMutating && len(candidateScopes) > 0 {
		for _, cand := range candidateScopes {
			if err := activeManifest.AuthorizeOperation(tokenScopes, cand); err == nil {
				authErr = nil
				break
			} else {
				authErr = err
			}
		}
	}
	if authErr == nil {
		return nil
	}

	crp, _ := g.ledger.RecordRejection(ctx, ledger.IntentRecord{
		SessionID: sessionID, AgentIdentity: tok.Subject,
		ToolName: req.ToolName, Action: req.Action, Resource: req.Resource, Arguments: req.Arguments,
		MandateSignature: mandateSig, DPoPSignature: dpopSig,
		Verdict: ledger.VerdictDenyScope, RejectionReason: authErr.Error(),
	})
	return &ledger.RejectionError{Proof: crp, Err: authErr}
}

func (g *Gateway) evaluatePolicyWithRejection(ctx context.Context, tok *token.TaskToken, execCtx ExecutionContext, req ToolInvocationRequest, sessionID, mandateSig, dpopSig string) error {
	policyErr := g.policyEngine.Evaluate(ctx, tok, execCtx)
	if policyErr == nil {
		return nil
	}
	verdict := ledger.VerdictDenyDrift
	if errors.Is(policyErr, ErrScopeInsufficient) {
		verdict = ledger.VerdictDenyScope
	}
	crp, recordErr := g.ledger.RecordRejection(ctx, ledger.IntentRecord{
		SessionID: sessionID, AgentIdentity: tok.Subject,
		ToolName: req.ToolName, Action: req.Action, Resource: req.Resource, Arguments: req.Arguments,
		MandateSignature: mandateSig, DPoPSignature: dpopSig,
		Verdict: verdict, RejectionReason: policyErr.Error(),
	})
	if recordErr != nil {
		return fmt.Errorf("policy evaluation rejected (%w) and ledger recording failed: %w", policyErr, recordErr)
	}
	return &ledger.RejectionError{Proof: crp, Err: fmt.Errorf("policy evaluation rejected: %w", policyErr)}
}

func buildInvocationResponse(execID string, tok *token.TaskToken, req ToolInvocationRequest, result *ExecutionResult, receipt *ledger.SignedIntentReceipt) *ToolInvocationResponse {
	correlationJTI := tok.JTI
	if req.Headers != nil && strings.TrimSpace(req.Headers["X-Correlation-JTI"]) != "" {
		correlationJTI = strings.TrimSpace(req.Headers["X-Correlation-JTI"])
	}
	respHeaders := make(map[string]string)
	for k, v := range req.Headers {
		respHeaders[k] = v
	}
	respHeaders["X-Correlation-JTI"] = correlationJTI
	return &ToolInvocationResponse{
		ExecutionID:    execID,
		Result:         result,
		Receipt:        receipt,
		Headers:        respHeaders,
		CorrelationJTI: correlationJTI,
	}
}

func extractJWTSignature(jwtStr string) string {
	parts := strings.Split(jwtStr, ".")
	if len(parts) == 3 {
		return parts[2]
	}
	return jwtStr
}

func extractGatewayCandidateScopes(req ToolInvocationRequest) []attenuation.Scope {
	var scopes []attenuation.Scope
	seen := make(map[string]bool)

	addScope := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		s, err := attenuation.ParseScope(raw)
		if err == nil {
			seen[raw] = true
			scopes = append(scopes, s)
		}
	}

	// 0. Direct scopes on ToolName and Action if they match scope syntax
	addScope(req.ToolName)
	addScope(req.Action)

	// 1. "<tool>:<action>"
	addScope(fmt.Sprintf("%s:%s", req.ToolName, req.Action))

	// 2. "<tool>:<action>:<resource>"
	if req.Resource != "" {
		addScope(fmt.Sprintf("%s:%s:%s", req.ToolName, req.Action, req.Resource))
	}

	// 3. "tool:exec:<tool>:<action>" and "tool:exec:<tool>"
	addScope(fmt.Sprintf("tool:exec:%s:%s", req.ToolName, req.Action))
	addScope(fmt.Sprintf("tool:exec:%s", req.ToolName))

	// 4. If action, resource, or arguments specify state mutations, extract candidate mutating scopes
	allText := strings.ToLower(req.ToolName + " " + req.Action + " " + req.Resource + " " + strings.Join(req.Arguments, " "))
	if strings.Contains(allText, "merge_request") || strings.Contains(allText, "merge_requests") || strings.Contains(allText, "pull_request") || strings.Contains(allText, "mr") {
		if strings.Contains(allText, "approve") {
			addScope("merge_request:approve")
			addScope("mr:approve")
		}
		if strings.Contains(allText, "merge") && !strings.Contains(allText, "read") {
			addScope("merge_request:merge")
			addScope("mr:merge")
		}
	}
	if strings.Contains(allText, "push") {
		addScope("repository:push")
		addScope("repo:push")
		addScope("git:push")
	}
	if (strings.Contains(allText, "ci") || strings.Contains(allText, "pipeline") || strings.Contains(allText, "workflow")) && strings.Contains(allText, "trigger") {
		addScope("ci:trigger")
		addScope("pipeline:trigger")
	}

	return scopes
}

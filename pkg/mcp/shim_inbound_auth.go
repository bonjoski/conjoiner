package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/ledger"
	"github.com/bonjoski/conjoiner/pkg/token"
)

func (s *TransportShim) checkToolAuthAndReplay(ctx context.Context, msgID json.RawMessage, params ToolCallParams, paramsTrim []byte, activeSessionID string, clientOut io.Writer) (string, bool) {
	if s.cfg.AllowedMCPTools != nil && !isMCPToolAllowlisted(params.Name, s.cfg.AllowedMCPTools) {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, "", params.Arguments, ledger.VerdictDenyScope, "tool blocked by allowed_mcp_tools policy")
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Conjoiner policy blocked tool call: tool is not permitted by allowed_mcp_tools", UBMCPv1Error{
			Code: "CONJOINER_POLICY_TOOL_BLOCKED", ExitCode: ExitCodePolicyDeny, Retryable: false,
			Summary:        "Paused tool call: tool is not listed in BONJOSKI_POLICY_CONJOINER allowed_mcp_tools.",
			RemediationCmd: "conjoiner policy validate --stdin",
			Why:            "Explicit allowed_mcp_tools policy restricts which MCP tools may execute.",
			ReceiptID:      sirID,
		})
		return "", false
	}
	if !s.checkToolRevocationAndPresence(ctx, msgID, params, activeSessionID, clientOut) {
		return "", false
	}

	callNonce, callDPoP := extractCallAuthMeta(paramsTrim)
	if !s.checkToolNonce(ctx, msgID, params, activeSessionID, callNonce, clientOut) {
		return "", false
	}
	if !s.checkToolDPoP(ctx, msgID, params, activeSessionID, callNonce, callDPoP, clientOut) {
		return "", false
	}
	return callDPoP, true
}

func (s *TransportShim) checkToolRevocationAndPresence(ctx context.Context, msgID json.RawMessage, params ToolCallParams, activeSessionID string, clientOut io.Writer) bool {
	if s.revocationStore != nil {
		checkJTI, checkSID, checkSub := s.ActiveCorrelationJTI(), activeSessionID, ""
		if s.verifiedToken != nil {
			checkJTI, checkSID, checkSub = s.verifiedToken.JTI, s.verifiedToken.SessionID, s.verifiedToken.Subject
		}
		if s.revocationStore.IsRevoked(checkJTI, checkSID, checkSub) {
			sirID := s.recordSIR(ctx, activeSessionID, params.Name, "", params.Arguments, ledger.VerdictDenyScope, "task token revoked")
			s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Conjoiner policy blocked tool call: task token has been revoked", UBMCPv1Error{
				Code: "CONJOINER_TOKEN_REVOKED", ExitCode: ExitCodePolicyDeny, Retryable: false,
				Summary: "Paused tool call: task token has been revoked.", RemediationCmd: "fabrial session begin",
				Why: "Revoked tokens are immediately blocked across all MCP tool calls.", ReceiptID: sirID,
			})
			return false
		}
	}
	if s.cfg.RequireHardwarePresence {
		checker := s.presenceChecker
		if checker == nil {
			checker = NewDefaultPresenceChecker()
		}
		if err := checker.CheckPresence(ctx); err != nil {
			LogPresenceRejection(s.cfg.AuditLogPath, params.Name, activeSessionID, err)
			sirID := s.recordSIR(ctx, activeSessionID, params.Name, "", params.Arguments, ledger.VerdictDenyScope, "hardware presence failed")
			s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Zero-Background-Authority: User presence failed / locked", UBMCPv1Error{
				Code: "CONJOINER_PRESENCE_REQUIRED", ExitCode: ExitCodePolicyDeny, Retryable: true,
				Summary: "Paused tool call: active local user presence is required while workstation is unlocked.", RemediationCmd: "conjoiner explain dpop --why",
				Why: "Zero-Background-Authority prevents unattended agents from invoking tools while the workstation is locked.", ReceiptID: sirID,
			})
			return false
		}
	}
	return true
}

func extractCallAuthMeta(paramsTrim []byte) (string, string) {
	var holder struct {
		Nonce string `json:"nonce"`
		DPoP  string `json:"dpop"`
		Meta  struct {
			Nonce        string `json:"nonce"`
			SessionNonce string `json:"session_nonce"`
			DPoP         string `json:"dpop"`
			DPoPAlt      string `json:"DPoP"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(paramsTrim, &holder); err != nil {
		return "", ""
	}
	callNonce := holder.Nonce
	if callNonce == "" {
		callNonce = holder.Meta.Nonce
	}
	if callNonce == "" {
		callNonce = holder.Meta.SessionNonce
	}
	callDPoP := holder.DPoP
	if callDPoP == "" {
		callDPoP = holder.Meta.DPoP
	}
	if callDPoP == "" {
		callDPoP = holder.Meta.DPoPAlt
	}
	return callNonce, callDPoP
}

func (s *TransportShim) checkToolNonce(ctx context.Context, msgID json.RawMessage, params ToolCallParams, activeSessionID, callNonce string, clientOut io.Writer) bool {
	if s.cfg.RequireSessionNonce && callNonce == "" {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, "", params.Arguments, ledger.VerdictDenyScope, "missing required session-bound nonce")
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Conjoiner policy blocked tool call: missing required session-bound nonce", UBMCPv1Error{
			Code: "CONJOINER_NONCE_REQUIRED", ExitCode: ExitCodePolicyDeny, Retryable: true,
			Summary: "Paused tool call: missing required session-bound anti-replay nonce.", RemediationCmd: "conjoiner explain dpop --why",
			Why: "Session-bound nonces prevent replayed tool invocations across MCP sessions.", ReceiptID: sirID,
		})
		return false
	}
	if callNonce == "" {
		return true
	}
	if err := s.nonceTracker.ValidateAndConsume(activeSessionID, callNonce); err != nil {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, "", params.Arguments, ledger.VerdictDenyScope, "session-bound nonce validation failed")
		if errors.Is(err, token.ErrReplayDetected) {
			s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Conjoiner policy blocked tool call: tool call replay detected (nonce already consumed)", UBMCPv1Error{
				Code: "CONJOINER_NONCE_REPLAY", ExitCode: ExitCodePolicyDeny, Retryable: true,
				Summary: "Paused tool call: replayed session-bound nonce detected.", RemediationCmd: "conjoiner explain dpop --why",
				Why: "Each session-bound nonce can be consumed only once to neutralize replay attacks.", ReceiptID: sirID,
			})
			return false
		}
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, fmt.Sprintf("Conjoiner policy blocked tool call: invalid session-bound nonce: %v", err), UBMCPv1Error{
			Code: "CONJOINER_NONCE_INVALID", ExitCode: ExitCodePolicyDeny, Retryable: true,
			Summary: "Paused tool call: session-bound nonce failed validation.", RemediationCmd: "conjoiner explain dpop --why",
			Why: "Tool calls must present a fresh nonce bound to the active session identifier.", ReceiptID: sirID,
		})
		return false
	}
	return true
}

func (s *TransportShim) checkToolDPoP(ctx context.Context, msgID json.RawMessage, params ToolCallParams, activeSessionID, callNonce, callDPoP string, clientOut io.Writer) bool {
	if !s.cfg.RequireDPoP && callDPoP == "" {
		return true
	}
	if strings.TrimSpace(callDPoP) == "" {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, "", params.Arguments, ledger.VerdictDenyScope, "missing required DPoP proof")
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Conjoiner policy blocked tool call: missing required RFC 9449 DPoP proof", UBMCPv1Error{
			Code: "CONJOINER_DPOP_INVALID", ExitCode: ExitCodePolicyDeny, Retryable: true,
			Summary: "Paused tool call: missing required RFC 9449 DPoP proof.", RemediationCmd: "conjoiner explain dpop --why",
			Why: "DPoP binds each tool invocation to the agent's ephemeral ML-DSA-87 keypair to defeat bearer token theft.", ReceiptID: sirID,
		})
		return false
	}
	_, jwk, dpopErr := token.ValidateProofWithKeyResolver(callDPoP, MCPDPoPMethod, MCPDPoPURI(params.Name), s.shimToken.Reveal(), callNonce, s.dpopMaxSkew, s.dpopReplayCache, time.Now().UTC(), s.cfg.DPoPKeyResolver)
	if dpopErr == nil && s.verifiedToken != nil && s.verifiedToken.CNF.JKT != "" && !s.verifiedToken.VerifyDPoPBinding(jwk.Thumbprint()) {
		dpopErr = errors.New("DPoP key thumbprint does not match task token cnf.jkt binding")
	}
	if dpopErr != nil {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyScope, "DPoP validation failed")
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, "Conjoiner policy blocked tool call: RFC 9449 DPoP proof failed verification", UBMCPv1Error{
			Code: "CONJOINER_DPOP_INVALID", ExitCode: ExitCodePolicyDeny, Retryable: true,
			Summary: "Paused tool call: RFC 9449 DPoP proof failed verification.", RemediationCmd: "conjoiner explain dpop --why",
			Why: "DPoP proof signatures, URI bindings, freshness, and key thumbprints must verify before executing tools.", ReceiptID: sirID,
		})
		return false
	}
	return true
}

func (s *TransportShim) checkToolContentSafety(ctx context.Context, msgID json.RawMessage, params ToolCallParams, callDPoP, activeSessionID string, clientOut io.Writer) bool {
	if injected, reason := DetectPromptInjection(params.Name); injected {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyDrift, "prompt injection in tool name")
		s.writeToolDenial(clientOut, msgID, ErrCodePromptInjectionDetected, fmt.Sprintf("Conjoiner policy blocked tool call: %s", reason), UBMCPv1Error{
			Code: "CONJOINER_DENY_DRIFT", ExitCode: ExitCodePolicyDeny, Retryable: false,
			Summary: "Paused tool call: prompt-injection or unauthorized reflection pattern detected in tool name.", RemediationCmd: "conjoiner explain mcp --why",
			Why: "Conjoiner blocks prompt-injection directives and role markers before forwarding requests to MCP servers.", ReceiptID: sirID,
		})
		return false
	}
	if len(params.Arguments) > 0 {
		if injected, reason := DetectJSONPromptInjection(params.Arguments); injected {
			sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyDrift, "prompt injection in tool arguments")
			s.writeToolDenial(clientOut, msgID, ErrCodePromptInjectionDetected, fmt.Sprintf("Conjoiner policy blocked tool call: %s", reason), UBMCPv1Error{
				Code: "CONJOINER_DENY_DRIFT", ExitCode: ExitCodePolicyDeny, Retryable: false,
				Summary: "Paused tool call: prompt-injection or unauthorized reflection pattern detected in arguments.", RemediationCmd: "conjoiner explain mcp --why",
				Why: "Untrusted tool arguments containing instruction overrides or role tags are blocked fail-closed.", ReceiptID: sirID,
			})
			return false
		}
	}
	if !s.checkToolCanaryAndTaint(ctx, msgID, params, callDPoP, activeSessionID, clientOut) {
		return false
	}
	if err := s.validateArgumentPaths(params.Arguments); err != nil {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyDrift, "path containment escape")
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, fmt.Sprintf("Conjoiner policy blocked tool call: %v", err), UBMCPv1Error{
			Code: "CONJOINER_PATH_CONTAINMENT_DENY", ExitCode: ExitCodePolicyDeny, Retryable: true,
			Summary: "Paused tool call: requested file path escapes the confined workspace root.", RemediationCmd: "conjoiner gate confinement --root . --path <relative-path>",
			Why: "All MCP file paths must resolve strictly inside the canonical repository root without traversal or outside symlinks.", ReceiptID: sirID,
		})
		return false
	}
	return true
}

func (s *TransportShim) checkToolCanaryAndTaint(ctx context.Context, msgID json.RawMessage, params ToolCallParams, callDPoP, activeSessionID string, clientOut io.Writer) bool {
	if s.canaryGuard != nil {
		var hit CanaryMatch
		matched := false
		if m, ok := s.canaryGuard.Match([]byte(params.Name)); ok {
			hit, matched = m, true
		} else if len(params.Arguments) > 0 {
			if m, ok := s.canaryGuard.MatchJSON(params.Arguments); ok {
				hit, matched = m, true
			}
		}
		if matched {
			s.canaryGuard.EmitArgusAlert(hit, params.Name)
			digestTag, digestAlg := hit.ValueSHA512, "sha512"
			if digestTag == "" {
				digestTag, digestAlg = hit.ValueSHA256, "sha256"
			}
			reason := fmt.Sprintf("canary tripwire triggered (canary_id=%s kind=%s %s=%s)", hit.CanaryID, hit.Kind, digestAlg, digestTag)
			sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyDrift, reason)
			s.writeToolDenial(clientOut, msgID, ErrCodeTaintViolation, "Conjoiner policy blocked tool call: "+reason, UBMCPv1Error{
				Code: "CONJOINER_CANARY_TRIPWIRE", ExitCode: ExitCodePolicyDeny, Retryable: false,
				Summary: "Halted tool call: Airlock session canary tripwire triggered in MCP arguments.", RemediationCmd: "conjoiner explain blast-radius --why",
				Why: "A decoy credential planted inside the sandboxed virtual HOME appeared in an outbound MCP tool call.", ReceiptID: sirID,
			})
			return false
		}
	}
	if s.taintGate != nil && IsEgressToolName(params.Name) {
		taintSessionID := activeSessionID
		if taintSessionID == "" {
			taintSessionID = "default"
		}
		if allowed, reason := s.taintGate.EvaluateEgress(taintSessionID, params.Name, params.Arguments); !allowed {
			sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyDrift, "taint gate egress violation")
			s.writeToolDenial(clientOut, msgID, ErrCodeTaintViolation, fmt.Sprintf("Conjoiner policy blocked egress: %s", reason), UBMCPv1Error{
				Code: "CONJOINER_DENY_DRIFT", ExitCode: ExitCodePolicyDeny, Retryable: false,
				Summary: "Paused outbound egress tool call: sensitive session data or high-entropy secret detected.", RemediationCmd: "conjoiner explain blast-radius --why",
				Why: "Conjoiner's dynamic taint gate prevents multi-step exfiltration of sensitive files read earlier in the session.", ReceiptID: sirID,
			})
			return false
		}
	}
	return true
}

func (s *TransportShim) checkToolScopeAndPins(ctx context.Context, msgID json.RawMessage, params ToolCallParams, callDPoP, activeSessionID string, clientOut io.Writer) bool {
	candidateScopes := extractToolCandidateScopes(params.Name)
	if s.workflowManifest != nil {
		if authErr := s.authorizeWorkflowScopes(candidateScopes); authErr != nil {
			sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyScope, "workflow manifest denied scope")
			safeTool := sanitizeSafeToolLabel(params.Name)
			s.writeToolDenial(clientOut, msgID, ErrCodeScopeDenied, fmt.Sprintf("Monotonic scope attenuation denied tool invocation: %v", authErr), UBMCPv1Error{
				Code: "CONJOINER_DENY_SCOPE", ExitCode: ExitCodePolicyDeny, Retryable: false,
				Summary: fmt.Sprintf("Paused tool '%s': operation is outside the workflow manifest scope.", safeTool), RemediationCmd: "conjoiner explain scope --why",
				Why: "Monotonic workflow attenuation blocks state-mutating or unpermitted operations outside the granted scope intersection.", ReceiptID: sirID,
			})
			return false
		}
	}

	authorized := false
	for _, cand := range candidateScopes {
		if s.scopeSet.Contains(cand) {
			authorized = true
			break
		}
	}
	if !authorized {
		toolScope := fmt.Sprintf("tool:exec:%s", params.Name)
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyScope, "monotonic scope attenuation denied")
		safeTool := sanitizeSafeToolLabel(params.Name)
		s.writeToolDenial(clientOut, msgID, ErrCodeScopeDenied, fmt.Sprintf("Monotonic scope attenuation denied tool invocation: %s (required: %s)", params.Name, toolScope), UBMCPv1Error{
			Code: "CONJOINER_DENY_SCOPE", ExitCode: ExitCodePolicyDeny, Retryable: false,
			Summary: fmt.Sprintf("Paused tool '%s': capability is outside granted monotonic scope.", safeTool), RemediationCmd: "conjoiner explain scope --why",
			Why: "Subagent tool invocations require an explicit matching scope within the attenuated delegation chain.", ReceiptID: sirID,
		})
		return false
	}

	if s.pinStore != nil && !s.pinStore.HasPin(params.Name) {
		sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictDenyDrift, "unpinned MCP tool call")
		safeTool := sanitizeSafeToolLabel(params.Name)
		s.writeToolDenial(clientOut, msgID, ErrCodePolicyViolation, fmt.Sprintf("Conjoiner policy blocked unpinned MCP tool call: %s", safeTool), UBMCPv1Error{
			Code: "CONJOINER_MCP_SCHEMA_PIN_DENIED", ExitCode: ExitCodePolicyDeny, Retryable: false,
			Summary:        fmt.Sprintf("Paused tool '%s': tool has no pinned canonical SHA-512 schema hash.", safeTool),
			RemediationCmd: "conjoiner mcp pin --manifest <tools.json> --server-id " + sanitizeSafeToolLabel(s.pinStore.ServerID()),
			Why:            "MCP schema pinning blocks unpinned tools and post-approval tool-schema drift fail-closed.", ReceiptID: sirID,
		})
		return false
	}
	return true
}

func (s *TransportShim) authorizeWorkflowScopes(candidateScopes []attenuation.Scope) error {
	var authErr error
	hasMutating := false
	for _, cand := range candidateScopes {
		if attenuation.IsStateMutating(cand) {
			hasMutating = true
			if err := s.workflowManifest.AuthorizeOperation(s.parentScopeSet, cand); err != nil {
				return err
			}
		}
	}
	if !hasMutating && len(candidateScopes) > 0 {
		for _, cand := range candidateScopes {
			if err := s.workflowManifest.AuthorizeOperation(s.parentScopeSet, cand); err == nil {
				return nil
			} else {
				authErr = err
			}
		}
	}
	return authErr
}

// extractToolCandidateScopes computes structured candidate scopes for an MCP tool name.
func extractToolCandidateScopes(toolName string) []attenuation.Scope {
	var scopes []attenuation.Scope
	seen := make(map[string]bool)
	addScope := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seen[trimmed] {
			return
		}
		if s, err := attenuation.ParseScope(trimmed); err == nil {
			seen[trimmed] = true
			scopes = append(scopes, s)
		}
	}
	addScope(fmt.Sprintf("tool:exec:%s", toolName))
	addScope(toolName)
	if strings.Contains(toolName, "_") {
		lastUnderscore := strings.LastIndex(toolName, "_")
		if lastUnderscore > 0 && lastUnderscore < len(toolName)-1 {
			domainPart := toolName[:lastUnderscore]
			actionPart := toolName[lastUnderscore+1:]
			addScope(fmt.Sprintf("%s:%s", domainPart, actionPart))
			for _, prefix := range []string{"gitlab_", "github_", "mcp_"} {
				if strings.HasPrefix(domainPart, prefix) {
					addScope(fmt.Sprintf("%s:%s", strings.TrimPrefix(domainPart, prefix), actionPart))
				}
			}
		}
	}
	return scopes
}

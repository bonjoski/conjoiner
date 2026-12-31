package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/ledger"
)

func writeJSONRPCError(w io.Writer, id json.RawMessage, code int, message string) {
	if w == nil {
		return
	}
	errResp := NewErrorResponse(id, code, message)
	respBytes, err := json.Marshal(errResp)
	if err != nil {
		return
	}
	respBytes = append(respBytes, '\n')
	_, _ = w.Write(respBytes)
}

func (s *TransportShim) writeToolDenial(w io.Writer, id json.RawMessage, legacyCode int, legacyMessage string, ubErr UBMCPv1Error) {
	if w == nil {
		return
	}
	toolRes := NewUBMCPv1ErrorResult(ubErr)
	if s.ubMCPv1Errors {
		resp, err := NewSuccessResponse(id, toolRes)
		if err != nil {
			return
		}
		respBytes, err := json.Marshal(resp)
		if err != nil {
			return
		}
		respBytes = append(respBytes, '\n')
		_, _ = w.Write(respBytes)
		return
	}

	errResp := NewErrorResponseWithData(id, legacyCode, legacyMessage, toolRes.StructuredContent)
	respBytes, err := json.Marshal(errResp)
	if err != nil {
		return
	}
	respBytes = append(respBytes, '\n')
	_, _ = w.Write(respBytes)
}

// hasDuplicateJSONKeys detects duplicate keys in any JSON object within data to prevent parser-differential smuggling.
func hasDuplicateJSONKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		isObj      bool
		expectKey  bool
		seenFields map[string]bool
	}
	var stack []frame

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}

		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.isObj && top.expectKey {
				if delim, ok := tok.(json.Delim); ok && delim == '}' {
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && stack[len(stack)-1].isObj {
						stack[len(stack)-1].expectKey = true
					}
					continue
				}
				keyStr, ok := tok.(string)
				if !ok || top.seenFields[keyStr] {
					return true
				}
				top.seenFields[keyStr] = true
				top.expectKey = false
				continue
			}
		}

		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, frame{isObj: true, expectKey: true, seenFields: make(map[string]bool)})
			case '[':
				stack = append(stack, frame{isObj: false})
			case ']', '}':
				if len(stack) == 0 {
					return true
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}

		if len(stack) > 0 && stack[len(stack)-1].isObj {
			stack[len(stack)-1].expectKey = true
		}
	}
}

// HandleInboundLine evaluates and filters an inbound JSON-RPC message.
// If permitted and serverIn is non-nil, writes the (potentially lineage-enriched) frame to serverIn.
func (s *TransportShim) HandleInboundLine(line []byte, serverIn io.Writer, clientOut io.Writer) bool {
	return s.handleInboundLineContext(s.lifecycleCtx(), line, serverIn, clientOut)
}

func (s *TransportShim) handleInboundLine(line []byte, serverIn io.Writer, clientOut io.Writer) bool {
	return s.handleInboundLineContext(s.lifecycleCtx(), line, serverIn, clientOut)
}

func (s *TransportShim) handleInboundLineContext(ctx context.Context, line []byte, serverIn io.Writer, clientOut io.Writer) bool {
	forwarded, ok := s.processInboundLine(ctx, line, clientOut)
	if ok && serverIn != nil {
		if !bytes.HasSuffix(forwarded, []byte("\n")) {
			forwarded = append(forwarded, '\n')
		}
		_, _ = serverIn.Write(forwarded)
	}
	return ok
}

func (s *TransportShim) recordSIR(ctx context.Context, sessionID, toolName, dpopSig string, rawArgs json.RawMessage, verdict ledger.PolicyVerdict, reason string) string {
	if s.ledger == nil {
		return ""
	}
	if strings.TrimSpace(sessionID) == "" {
		sessionID = "default"
	}
	agentID := "mcp-agent"
	if s.verifiedToken != nil && s.verifiedToken.Subject != "" {
		agentID = s.verifiedToken.Subject
	}
	var argSlice []string
	if len(rawArgs) > 0 {
		argSlice = []string{string(rawArgs)}
	}
	intent := ledger.IntentRecord{
		SessionID:       sessionID,
		AgentIdentity:   agentID,
		ToolName:        toolName,
		Action:          "tools/call",
		ArgumentDigest:  ledger.ComputeArgumentDigest(toolName, "tools/call", "", argSlice),
		DPoPSignature:   dpopSig,
		Verdict:         verdict,
		RejectionReason: reason,
	}

	recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer recCancel()

	var receiptID string
	if verdict == ledger.VerdictAllow {
		if rec, err := s.ledger.Record(recCtx, intent); err == nil && rec != nil {
			receiptID = FormatBLPRReceiptID(rec.ReceiptID)
		}
	} else {
		if proof, err := s.ledger.RecordRejection(recCtx, intent); err == nil && proof != nil && proof.Receipt != nil {
			receiptID = FormatBLPRReceiptID(proof.Receipt.ReceiptID)
		}
	}
	if receiptID != "" {
		s.pendingMu.Lock()
		s.lastSIRID = receiptID
		s.pendingMu.Unlock()
	}
	return receiptID
}

func sanitizeSafeToolLabel(toolName string) string {
	clean := sanitizeUBText(toolName)
	if clean == "" || len(clean) > 64 {
		return "<redacted-tool>"
	}
	if injected, _ := DetectPromptInjection(clean); injected {
		return "<redacted-tool>"
	}
	for _, r := range clean {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != ':' && r != '.' {
			return "<redacted-tool>"
		}
	}
	return clean
}

var pathArgumentKeys = map[string]bool{
	"path": true, "file": true, "file_path": true, "filepath": true,
	"target_path": true, "target": true, "dir": true, "directory": true,
	"workspace": true, "root": true, "manifest_path": true, "output": true,
	"dest": true, "source": true, "src": true,
}

func (s *TransportShim) validateArgumentPaths(rawArgs json.RawMessage) error {
	if s.workspaceRoot == "" || s.pathValidator == nil || len(rawArgs) == 0 {
		return nil
	}
	var decoded any
	if err := json.Unmarshal(rawArgs, &decoded); err != nil {
		return nil
	}
	return s.walkAndValidatePaths(decoded)
}

func (s *TransportShim) walkAndValidatePaths(v any) error {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if pathArgumentKeys[strings.ToLower(strings.TrimSpace(k))] {
				if p, ok := val.(string); ok && strings.TrimSpace(p) != "" {
					if _, err := s.pathValidator.ValidatePath(s.workspaceRoot, p); err != nil {
						return err
					}
				}
			}
			if err := s.walkAndValidatePaths(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range node {
			if err := s.walkAndValidatePaths(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func injectLineageIntoInboundFrame(trimmed []byte, sessionID, sirID string) []byte {
	if sessionID == "" && sirID == "" {
		return trimmed
	}
	var msgObj map[string]any
	if err := json.Unmarshal(trimmed, &msgObj); err != nil {
		return trimmed
	}
	paramsObj, ok := msgObj["params"].(map[string]any)
	if !ok {
		return trimmed
	}
	metaObj, ok := paramsObj["_meta"].(map[string]any)
	if !ok {
		metaObj = make(map[string]any)
	}
	if sessionID != "" {
		metaObj["FABRIAL_SESSION_ID"] = sessionID
	}
	if sirID != "" {
		metaObj["CONJOINER_SIR_ID"] = sirID
	}
	paramsObj["_meta"] = metaObj
	msgObj["params"] = paramsObj
	out, err := json.Marshal(msgObj)
	if err != nil {
		return trimmed
	}
	return out
}

// processInboundLine checks permissions, DPoP, path containment, taint, and prompt injection on inbound client messages.
// Fails closed (returns nil, false and writes an error/UB-MCP-v1 CallToolResult) on batch arrays, malformed JSON, or policy violations.
func (s *TransportShim) processInboundLine(ctx context.Context, line []byte, clientOut io.Writer) ([]byte, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil, false
	}
	// CNJ-03: Explicitly reject JSON-RPC batch arrays `[...]` (fail closed)
	if trimmed[0] == '[' {
		writeJSONRPCError(clientOut, nil, ErrCodeInvalidRequest, "Conjoiner policy rejected JSON-RPC batch array: single-request framing required")
		return nil, false
	}
	if trimmed[0] != '{' {
		writeJSONRPCError(clientOut, nil, ErrCodeParseError, "Conjoiner policy rejected non-object JSON-RPC frame")
		return nil, false
	}
	if hasDuplicateJSONKeys(trimmed) {
		writeJSONRPCError(clientOut, nil, ErrCodeInvalidRequest, "Conjoiner policy rejected JSON-RPC frame with duplicate object keys")
		return nil, false
	}

	var msg JSONRPCMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		writeJSONRPCError(clientOut, nil, ErrCodeParseError, "Conjoiner policy rejected malformed JSON-RPC message")
		return nil, false
	}
	if msg.JSONRPC != "" && msg.JSONRPC != "2.0" {
		writeJSONRPCError(clientOut, msg.ID, ErrCodeInvalidRequest, "Unsupported JSON-RPC version")
		return nil, false
	}
	if !s.checkLiveTokenStatus(ctx, msg, clientOut) {
		return nil, false
	}

	idStr := s.extractAndTrackCorrelation(msg)
	if strings.HasPrefix(msg.Method, "tools/") && msg.Method != "tools/list" && msg.Method != "tools/call" {
		writeJSONRPCError(clientOut, msg.ID, ErrCodeMethodNotFound, fmt.Sprintf("Unsupported MCP tools method: %s", msg.Method))
		return nil, false
	}
	if msg.Method == "tools/call" {
		return s.authorizeToolCall(ctx, trimmed, msg, idStr, clientOut)
	}
	return trimmed, true
}

func (s *TransportShim) checkLiveTokenStatus(ctx context.Context, msg JSONRPCMessage, clientOut io.Writer) bool {
	if s.verifiedToken != nil && s.verifiedToken.IsExpired(time.Now().UTC()) {
		if msg.Method == "tools/call" && s.ubMCPv1Errors {
			sirID := s.recordSIR(ctx, s.resolveSessionID(), "tools/call", "", nil, ledger.VerdictDenyScope, "task token expired")
			s.writeToolDenial(clientOut, msg.ID, ErrCodeTokenExpired, "Conjoiner task token has expired", UBMCPv1Error{
				Code: "CONJOINER_TOKEN_EXPIRED", ExitCode: ExitCodePolicyDeny, Retryable: true,
				Summary:        "Paused tool call: Conjoiner ephemeral task token has expired.",
				RemediationCmd: "conjoiner token issue --ttl 30s",
				Why:            "Ephemeral 30-second tokens limit blast radius and must be refreshed before invoking tools.",
				ReceiptID:      sirID,
			})
			return false
		}
		writeJSONRPCError(clientOut, msg.ID, ErrCodeTokenExpired, "Conjoiner task token has expired")
		return false
	}
	if s.verifiedToken != nil && s.revocationStore != nil && s.revocationStore.IsRevoked(s.verifiedToken.JTI, s.verifiedToken.SessionID, s.verifiedToken.Subject) {
		if msg.Method == "tools/call" && s.ubMCPv1Errors {
			sirID := s.recordSIR(ctx, s.resolveSessionID(), "tools/call", "", nil, ledger.VerdictDenyScope, "task token revoked")
			s.writeToolDenial(clientOut, msg.ID, ErrCodePolicyViolation, "Conjoiner task token has been revoked", UBMCPv1Error{
				Code: "CONJOINER_TOKEN_REVOKED", ExitCode: ExitCodePolicyDeny, Retryable: false,
				Summary:        "Paused tool call: Conjoiner task token has been revoked.",
				RemediationCmd: "fabrial session begin",
				Why:            "Revoked tokens are permanently rejected to halt compromised or ended agent sessions.",
				ReceiptID:      sirID,
			})
			return false
		}
		writeJSONRPCError(clientOut, msg.ID, ErrCodePolicyViolation, "Conjoiner task token has been revoked")
		return false
	}
	return true
}

func (s *TransportShim) extractAndTrackCorrelation(msg JSONRPCMessage) string {
	reqJTI := s.activeCorrelationJTI
	if len(msg.Params) > 0 {
		var metaHolder struct {
			Meta struct {
				JTI            string `json:"jti"`
				CorrelationJTI string `json:"X-Correlation-JTI"`
			} `json:"_meta"`
		}
		if err := json.Unmarshal(msg.Params, &metaHolder); err == nil {
			if metaHolder.Meta.CorrelationJTI != "" {
				reqJTI = metaHolder.Meta.CorrelationJTI
			} else if metaHolder.Meta.JTI != "" {
				reqJTI = metaHolder.Meta.JTI
			}
		}
	}
	if reqJTI != "" {
		s.pendingMu.Lock()
		s.activeCorrelationJTI = reqJTI
		s.pendingMu.Unlock()
	}

	idStr := string(msg.ID)
	if idStr != "" && msg.Method != "" {
		s.pendingMu.Lock()
		s.pending[idStr] = msg.Method
		if reqJTI != "" {
			s.pendingCorrelationJTI[idStr] = reqJTI
		}
		s.pendingMu.Unlock()
	}
	return idStr
}

func (s *TransportShim) authorizeToolCall(ctx context.Context, trimmed []byte, msg JSONRPCMessage, idStr string, clientOut io.Writer) ([]byte, bool) {
	paramsTrim := bytes.TrimSpace(msg.Params)
	if len(paramsTrim) == 0 || paramsTrim[0] != '{' {
		writeJSONRPCError(clientOut, msg.ID, ErrCodeInvalidParams, "Malformed or missing tools/call params object")
		return nil, false
	}
	var params ToolCallParams
	if err := json.Unmarshal(paramsTrim, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		writeJSONRPCError(clientOut, msg.ID, ErrCodeInvalidParams, "Invalid tools/call parameters: tool name is required")
		return nil, false
	}

	activeSessionID := s.resolveSessionID()
	if activeSessionID == "" && s.verifiedToken != nil && s.verifiedToken.Subject != "" {
		activeSessionID = s.verifiedToken.Subject
	}

	callDPoP, ok := s.checkToolAuthAndReplay(ctx, msg.ID, params, paramsTrim, activeSessionID, clientOut)
	if !ok {
		return nil, false
	}
	if !s.checkToolContentSafety(ctx, msg.ID, params, callDPoP, activeSessionID, clientOut) {
		return nil, false
	}
	if !s.checkToolScopeAndPins(ctx, msg.ID, params, callDPoP, activeSessionID, clientOut) {
		return nil, false
	}

	sirID := s.recordSIR(ctx, activeSessionID, params.Name, callDPoP, params.Arguments, ledger.VerdictAllow, "")
	if idStr != "" && sirID != "" {
		s.pendingMu.Lock()
		s.pendingSIRID[idStr] = sirID
		s.pendingMu.Unlock()
	}
	return injectLineageIntoInboundFrame(trimmed, activeSessionID, sirID), true
}

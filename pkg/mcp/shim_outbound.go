package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/ledger"
)

// HandleOutboundLine inspects, tags trace metadata, and sanitizes an outbound JSON-RPC message.
func (s *TransportShim) HandleOutboundLine(line []byte) []byte {
	return s.handleOutboundLineContext(s.lifecycleCtx(), line)
}

func (s *TransportShim) handleOutboundLine(line []byte) []byte {
	return s.handleOutboundLineContext(s.lifecycleCtx(), line)
}

func (s *TransportShim) handleOutboundLineContext(ctx context.Context, line []byte) []byte {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if b, ok := marshalPinDeniedError(nil, ErrCodeInvalidRequest, "Conjoiner policy rejected JSON-RPC batch response array: single-response framing required"); ok {
			return b
		}
	}
	var msg JSONRPCMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		if s.pinStore != nil {
			if b, ok := marshalPinDeniedError(nil, ErrCodeParseError, "Conjoiner policy rejected unparseable MCP response under schema pinning"); ok {
				return b
			}
		}
		if s.cfg.ScrubSecrets && s.sanitizer != nil {
			if scrubbed, modified := s.sanitizer.ScrubSecrets(line); modified {
				return scrubbed
			}
		}
		return line
	}
	if hasDuplicateJSONKeys(trimmed) {
		if b, ok := marshalPinDeniedError(msg.ID, ErrCodeInvalidRequest, "Conjoiner policy rejected JSON-RPC response with duplicate object keys"); ok {
			return b
		}
	}

	method, corrJTI, sirID := s.popPendingOutboundMeta(msg.ID)
	sessID := s.resolveSessionID()

	if method == "tools/list" && len(msg.Result) > 0 {
		updatedLine, blockedResp := s.filterAndVerifyToolsList(ctx, &msg, line, sessID)
		if blockedResp != nil {
			return blockedResp
		}
		line = updatedLine
	}

	line = injectOutboundLineage(&msg, line, corrJTI, sessID, sirID)

	if s.cfg.ScrubSecrets && s.sanitizer != nil {
		if scrubbed, modified := s.sanitizer.ScrubSecrets(line); modified {
			return scrubbed
		}
	}
	return line
}

func marshalPinDeniedError(id json.RawMessage, code int, msg string) ([]byte, bool) {
	errMsg := NewErrorResponseWithData(id, code, msg, map[string]any{
		"code":      "CONJOINER_MCP_SCHEMA_PIN_DENIED",
		"exit_code": ExitCodePolicyDeny,
	})
	b, err := json.Marshal(errMsg)
	return b, err == nil
}

func (s *TransportShim) popPendingOutboundMeta(msgID json.RawMessage) (string, string, string) {
	idStr := string(msgID)
	var method, corrJTI, sirID string
	if idStr != "" {
		s.pendingMu.Lock()
		method = s.pending[idStr]
		corrJTI = s.pendingCorrelationJTI[idStr]
		sirID = s.pendingSIRID[idStr]
		delete(s.pending, idStr)
		delete(s.pendingCorrelationJTI, idStr)
		delete(s.pendingSIRID, idStr)
		s.pendingMu.Unlock()
	}
	if corrJTI == "" {
		corrJTI = s.ActiveCorrelationJTI()
	}
	if sirID == "" {
		sirID = s.LastSIRID()
	}
	return method, corrJTI, sirID
}

func (s *TransportShim) filterAndVerifyToolsList(ctx context.Context, msg *JSONRPCMessage, line []byte, sessID string) ([]byte, []byte) {
	var rawList struct {
		Tools []json.RawMessage `json:"tools"`
	}
	var toolResult ToolListResult
	rawErr := json.Unmarshal(msg.Result, &rawList)
	toolErr := json.Unmarshal(msg.Result, &toolResult)
	if s.pinStore != nil && (rawErr != nil || toolErr != nil || len(rawList.Tools) != len(toolResult.Tools) || hasDuplicateJSONKeys(msg.Result)) {
		_ = s.recordSIR(ctx, sessID, "tools/list", "", nil, ledger.VerdictDenyDrift, "malformed tools/list payload under schema pinning")
		if b, ok := marshalPinDeniedError(msg.ID, ErrCodePolicyViolation, "Conjoiner policy blocked malformed tools/list response under schema pinning"); ok {
			return nil, b
		}
	}
	if rawErr != nil || toolErr != nil {
		return line, nil
	}

	filtered := make([]ToolDef, 0, len(toolResult.Tools))
	for i, t := range toolResult.Tools {
		tScope, err := attenuation.ParseScope(fmt.Sprintf("tool:exec:%s", t.Name))
		if err != nil || !s.scopeSet.Contains(tScope) || (s.cfg.AllowedMCPTools != nil && !isMCPToolAllowlisted(t.Name, s.cfg.AllowedMCPTools)) {
			continue
		}
		if s.pinStore != nil && i < len(rawList.Tools) {
			if pinErr := s.pinStore.VerifyToolEntry(rawList.Tools[i]); pinErr != nil {
				_ = s.recordSIR(ctx, sessID, t.Name, "", nil, ledger.VerdictDenyDrift, pinErr.Error())
				safeTool := sanitizeSafeToolLabel(t.Name)
				errMsg := NewErrorResponseWithData(msg.ID, ErrCodePolicyViolation,
					fmt.Sprintf("Conjoiner policy blocked drifted or unpinned MCP tool %q: %s", safeTool, sanitizeUBText(pinErr.Error())),
					map[string]any{
						"code":      "CONJOINER_MCP_SCHEMA_PIN_DENIED",
						"exit_code": ExitCodePolicyDeny,
						"tool":      safeTool,
					})
				if b, mErr := json.Marshal(errMsg); mErr == nil {
					return nil, b
				}
			}
		}
		filtered = append(filtered, t)
	}
	toolResult.Tools = filtered
	if newResultBytes, err := json.Marshal(toolResult); err == nil {
		msg.Result = newResultBytes
		if newMsgBytes, err := json.Marshal(msg); err == nil {
			return newMsgBytes, nil
		}
	}
	return line, nil
}

func injectOutboundLineage(msg *JSONRPCMessage, line []byte, corrJTI, sessID, sirID string) []byte {
	if (corrJTI == "" && sessID == "" && sirID == "") || len(msg.Result) == 0 || !bytes.HasPrefix(bytes.TrimSpace(msg.Result), []byte("{")) {
		return line
	}
	var resObj map[string]any
	if err := json.Unmarshal(msg.Result, &resObj); err != nil {
		return line
	}
	metaMap, ok := resObj["_meta"].(map[string]any)
	if !ok {
		metaMap = make(map[string]any)
	}
	if corrJTI != "" {
		metaMap["X-Correlation-JTI"] = corrJTI
	}
	if sessID != "" {
		metaMap["FABRIAL_SESSION_ID"] = sessID
	}
	if sirID != "" {
		metaMap["CONJOINER_SIR_ID"] = sirID
	}
	resObj["_meta"] = metaMap
	if newResultBytes, err := json.Marshal(resObj); err == nil {
		msg.Result = newResultBytes
		if newMsgBytes, err := json.Marshal(msg); err == nil {
			return newMsgBytes
		}
	}
	return line
}

// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_CONJOINER
// startup enforcement for Conjoiner via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Conjoiner tool identifier.
	ToolName = "conjoiner"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_CONJOINER"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_CONJOINER at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_CONJOINER fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_CONJOINER policy")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Conjoiner.
type Policy struct {
	NISTTenetsEnforced     bool     `json:"nist_tenets_enforced"`
	AllowedMCPTools        []string `json:"allowed_mcp_tools"`
	MonotonicAttenuation   bool     `json:"monotonic_attenuation"`
	MaxTokenTTLSeconds     int      `json:"max_token_ttl_seconds"`
	DPoPRequired           bool     `json:"dpop_required"`
	MaxDelegationDepth     int      `json:"max_delegation_depth"`
	InstantRevocationBus   bool     `json:"instant_revocation_bus"`
	AllowedTargetAudiences []string `json:"allowed_target_audiences"`
}

// DefaultPolicy returns Conjoiner's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		NISTTenetsEnforced:     true,
		AllowedMCPTools:        []string{"read_file", "git_status", "run_command"},
		MonotonicAttenuation:   true,
		MaxTokenTTLSeconds:     30,
		DPoPRequired:           true,
		MaxDelegationDepth:     3,
		InstantRevocationBus:   true,
		AllowedTargetAudiences: []string{"https://api.bonjo.dev", "fabrial-control-plane"},
	}
}

// CheckTokenTTL rejects requested token TTL values outside (0, max_token_ttl_seconds].
func (p Policy) CheckTokenTTL(ttl time.Duration) error {
	if p.MaxTokenTTLSeconds <= 0 {
		return nil
	}
	limit := time.Duration(p.MaxTokenTTLSeconds) * time.Second
	if ttl <= 0 || ttl > limit {
		return &PolicyError{
			Field:   "max_token_ttl_seconds",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("requested token TTL exceeds max_token_ttl_seconds limit (%ds)", p.MaxTokenTTLSeconds),
		}
	}
	return nil
}

// CheckDelegationDepth rejects delegation when currentDepth has already reached max_delegation_depth.
func (p Policy) CheckDelegationDepth(currentDepth int) error {
	if p.MaxDelegationDepth <= 0 {
		return nil
	}
	if currentDepth >= p.MaxDelegationDepth {
		return &PolicyError{
			Field:   "max_delegation_depth",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("delegation depth reaches max_delegation_depth ceiling (%d)", p.MaxDelegationDepth),
		}
	}
	return nil
}

// CheckAudience enforces exact allowlist matching against allowed_target_audiences.
// A nil slice means unrestricted/unset; a non-nil empty slice fails closed (deny-all).
func (p Policy) CheckAudience(audience string) error {
	if p.AllowedTargetAudiences == nil {
		return nil
	}
	if audience != "" {
		for _, allowed := range p.AllowedTargetAudiences {
			if audience == allowed {
				return nil
			}
		}
	}
	return &PolicyError{
		Field:   "allowed_target_audiences",
		Code:    "POLICY_BLOCK",
		Message: "target audience is not permitted by allowed_target_audiences policy",
	}
}

// CheckMCPToolAllowed enforces exact allowlist matching against allowed_mcp_tools.
// A nil slice means unrestricted/unset; a non-nil empty slice fails closed (deny-all).
func (p Policy) CheckMCPToolAllowed(toolName string) error {
	if p.AllowedMCPTools == nil {
		return nil
	}
	if toolName != "" {
		for _, allowed := range p.AllowedMCPTools {
			if toolName == allowed {
				return nil
			}
		}
	}
	return &PolicyError{
		Field:   "allowed_mcp_tools",
		Code:    "POLICY_BLOCK",
		Message: "MCP tool call is not permitted by allowed_mcp_tools policy",
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_CONJOINER if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	if errs := validateTrimmedSlices(pol); len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Conjoiner policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	resp.Errors = normalizeValidationErrors(resp.Errors)
	if !resp.Valid {
		return resp
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}}
		resp.Valid = false
		return resp
	}
	if extra := postValidatePolicy(req.Policy); len(extra) > 0 {
		resp.Errors = append(resp.Errors, extra...)
		resp.Valid = false
	}
	return resp
}

// ValidatePolicyBlock validates a raw policy JSON object against the embedded PPMS v1 schema.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	errs, _ := validator().ValidatePolicyBlock(rawPolicy)
	errs = normalizeValidationErrors(errs)
	if len(errs) > 0 {
		return errs
	}
	return postValidatePolicy(rawPolicy)
}

func normalizeValidationErrors(errs []ValidationError) []ValidationError {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
	return errs
}

func postValidatePolicy(rawPolicy []byte) []ValidationError {
	var pol Policy
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}}
	}
	return validateTrimmedSlices(pol)
}

func validateTrimmedSlices(pol Policy) []ValidationError {
	var errs []ValidationError
	check := func(field string, items []string) {
		for i, s := range items {
			if strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("%s[%d]", field, i),
					Code:    "INVALID_VALUE",
					Message: fmt.Sprintf("%s[%d] invalid string", field, i),
				})
			}
		}
	}
	check("allowed_mcp_tools", pol.AllowedMCPTools)
	check("allowed_target_audiences", pol.AllowedTargetAudiences)
	return errs
}

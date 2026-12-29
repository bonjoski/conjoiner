package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/conjoiner/pkg/version"
)

func TestManifest_ParityVersionAndHermeticity(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("read repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded manifest drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if doc["tool"] != ToolName || doc["version"] != strings.TrimPrefix(version.Version, "v") {
		t.Fatalf("manifest header mismatch: tool=%v version=%v want=%s", doc["tool"], doc["version"], version.Version)
	}

	defaults := doc["defaults"].(map[string]any)
	b, _ := json.Marshal(defaults["baseline"])
	if errs := ValidatePolicyBlock(b); len(errs) > 0 {
		t.Fatalf("baseline default failed validation: %+v", errs)
	}
	if strings.Contains(string(embedded), "file://") || strings.Contains(string(embedded), "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_AdversarialVectorsAndConcurrency(t *testing.T) {
	okReq := `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":30,"max_delegation_depth":3}}`
	if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
		t.Fatalf("expected valid baseline request, got %+v", resp)
	}

	for _, bad := range []struct{ name, payload, code string }{
		{"empty", "", "EMPTY_INPUT"},
		{"trailing", okReq + `{"a":1}`, "TRAILING_DATA"},
		{"wrong proto", `{"protocol_version":"2.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true}}`, "UNSUPPORTED_PROTOCOL"},
		{"spoofed tool", `{"protocol_version":"1.0","tool":"airlock","policy":{"dpop_required":true,"monotonic_attenuation":true}}`, "TOOL_MISMATCH"},
		{"missing required", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true}}`, "REQUIRED_FIELD"},
		{"unknown field", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"allow_bearer":true}}`, "UNKNOWN_FIELD"},
		{"whitespace array item", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":[" read_file"]}}`, "INVALID_VALUE"},
		{"ttl out of range", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":9999}}`, "OUT_OF_RANGE"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(bad.payload))
			if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != bad.code {
				t.Fatalf("want %s, got %+v", bad.code, resp)
			}
		})
	}

	if resp := ValidateReader(strings.NewReader(strings.Repeat("a", MaxRequestBytes+64))); resp.Valid || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || !pol.DPoPRequired || !pol.MonotonicAttenuation || pol.MaxTokenTTLSeconds != 30 {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}

	pol, active, err = LoadFromEnvValue(`{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":10,"max_delegation_depth":1}`, true)
	if err != nil || !active || pol.MaxTokenTTLSeconds != 10 || pol.MaxDelegationDepth != 1 {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}

	const sentinel = "RAW_CONJOINER_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":["` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"]}`},
		{"unknown field", `{"dpop_required":true,"monotonic_attenuation":true,"evil":"` + sentinel + `"}`},
		{"unknown key sentinel", `{"dpop_required":true,"monotonic_attenuation":true,"` + sentinel + `":true}`},
		{"duplicate key", `{"dpop_required":false,"dpop_required":true,"monotonic_attenuation":true}`},
		{"trailing token", `{"dpop_required":true,"monotonic_attenuation":true}{"extra":1}`},
		{"missing required", `{"dpop_required":true}`},
		{"whitespace array item", `{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":["   "]}`},
		{"non-canonical envelope", `{"PROTOCOL_VERSION":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true}}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "non-canonical envelope" {
				resp := ValidateBytes([]byte(tc.raw))
				if resp.Valid {
					t.Fatalf("expected non-canonical envelope rejection")
				}
				return
			}
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			var pe *PolicyError
			if tc.name == "unknown key sentinel" && errors.As(err, &pe) && pe.Field != "$" {
				t.Fatalf("UNKNOWN_FIELD must report Field='$', got %q", pe.Field)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_DomainChecks(t *testing.T) {
	pol := DefaultPolicy()
	if err := pol.CheckTokenTTL(30 * time.Second); err != nil {
		t.Fatalf("expected 30s TTL allowed: %v", err)
	}
	if err := pol.CheckTokenTTL(31 * time.Second); err == nil {
		t.Fatalf("expected 31s TTL blocked")
	}
	if err := pol.CheckTokenTTL(0); err == nil {
		t.Fatalf("expected 0s TTL blocked")
	}
	if err := pol.CheckDelegationDepth(2); err != nil {
		t.Fatalf("expected depth 2 < 3 allowed: %v", err)
	}
	if err := pol.CheckDelegationDepth(3); err == nil {
		t.Fatalf("expected depth 3 >= 3 blocked")
	}
	if err := pol.CheckAudience("fabrial-control-plane"); err != nil {
		t.Fatalf("expected allowed audience: %v", err)
	}
	if err := pol.CheckAudience("https://evil.example"); err == nil {
		t.Fatalf("expected unlisted audience blocked")
	}
	if err := pol.CheckMCPToolAllowed("read_file"); err != nil {
		t.Fatalf("expected read_file allowed: %v", err)
	}
	if err := pol.CheckMCPToolAllowed("read_file\n"); err == nil {
		t.Fatalf("expected whitespace-padded MCP tool blocked")
	}
	if err := pol.CheckMCPToolAllowed("rm_rf_root"); err == nil {
		t.Fatalf("expected unlisted MCP tool blocked")
	}
}

func TestLoadFromEnvValue_EmptyAllowlistAndHardening(t *testing.T) {
	pol, active, err := LoadFromEnvValue(`{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":[],"allowed_target_audiences":[]}`, true)
	if err != nil || !active {
		t.Fatalf("expected empty allowlists to parse cleanly, got active=%v err=%v", active, err)
	}
	if err := pol.CheckMCPToolAllowed("read_file"); err == nil {
		t.Fatalf("empty allowed_mcp_tools must fail closed (deny-all)")
	}
	if err := pol.CheckAudience("fabrial-control-plane"); err == nil {
		t.Fatalf("empty allowed_target_audiences must fail closed (deny-all)")
	}
	if _, _, err := LoadFromEnvValue(`{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":[" read_file"]}`, true); err == nil {
		t.Fatalf("whitespace-padded allowed_mcp_tools item must fail closed")
	}
	deep := strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20)
	if _, _, err := LoadFromEnvValue(deep, true); err == nil {
		t.Fatalf("deeply nested JSON must fail closed")
	}
	if _, _, err := LoadFromEnvValue(`{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":["bad\u009b[31m"]}`, true); err == nil {
		t.Fatalf("C1 control characters must fail closed")
	}
	if _, _, err := LoadFromEnvValue(`{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":["bad\u202eoverride"]}`, true); err == nil {
		t.Fatalf("bidi override runes must fail closed")
	}
	if _, _, err := LoadFromEnvValue(`{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":["bad\u200bcf"]}`, true); err == nil {
		t.Fatalf("Unicode Cf zero-width runes must fail closed")
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"dpop_required":true,"monotonic_attenuation":true}`, true)
	f.Add(`{"dpop_required":true,"monotonic_attenuation":true,"evil":"SECRET"}`, true)
	f.Add(`{"dpop_required":false,"dpop_required":true,"monotonic_attenuation":true}`, true)
	f.Add(`{"dpop_required":true,"monotonic_attenuation":true}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		_, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet && (active || err != nil) {
			t.Fatalf("unset policy must return active=false err=nil")
		}
	})
}

func TestValidateBytes_WhitespaceAudienceSinglePass(t *testing.T) {
	raw := []byte(`{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"allowed_target_audiences":[" fabrial-control-plane"]}}`)
	resp := ValidateBytes(raw)
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "INVALID_VALUE" {
		t.Fatalf("expected INVALID_VALUE on whitespace audience, got %+v", resp)
	}
}

func TestValidate_UnknownFieldNormalizedToRoot(t *testing.T) {
	raw := []byte(`{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"SECRET_KEY_NAME":true}}`)
	resp := ValidateBytes(raw)
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "UNKNOWN_FIELD" || resp.Errors[0].Field != "$" {
		t.Fatalf("expected UNKNOWN_FIELD with Field='$', got %+v", resp)
	}
	errs := ValidatePolicyBlock([]byte(`{"dpop_required":true,"monotonic_attenuation":true,"SECRET_KEY_NAME":true}`))
	if len(errs) == 0 || errs[0].Code != "UNKNOWN_FIELD" || errs[0].Field != "$" {
		t.Fatalf("expected ValidatePolicyBlock UNKNOWN_FIELD Field='$', got %+v", errs)
	}
}

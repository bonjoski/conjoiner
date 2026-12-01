package epvp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
		{"unknown field", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"skip_dpop":true}}`, "UNKNOWN_FIELD"},
		{"ttl out of range", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":99999}}`, "OUT_OF_RANGE"},
		{"float depth", `{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_delegation_depth":2.5}}`, "INVALID_TYPE"},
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

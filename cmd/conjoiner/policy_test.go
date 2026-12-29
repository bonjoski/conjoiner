package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/mcp"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "conjoiner" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "identity_and_secrets" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":15}}`)
		code := runCLI([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":99999}}`)
		code := runCLI([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedRedactedAndExemptions(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_CONJOINER_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_CONJOINER fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{"dpop_required":true,"monotonic_attenuation":true,"`+rawSentinel+`":"`+rawSentinel+`"}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"token", "issue", "--scope", "fs:read:./src", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected exit %d, got %d (stderr=%q)", ux.ExitPolicyDeny, code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "CONJOINER_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_CONJOINER" || ff.Field != "$" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError with Field='$', got err=%v ff=%+v raw=%q", err, ff, stderr.String())
		}
	})

	t.Run("oversized policy fails closed", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{"dpop_required":true,"monotonic_attenuation":true,"allowed_mcp_tools":["`+strings.Repeat("A", epvp.MaxEnvPolicyBytes+32)+`"]}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"status", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected exit %d, got %d", ux.ExitPolicyDeny, code)
		}
		if strings.Contains(stderr.String(), strings.Repeat("A", 16)) {
			t.Fatalf("RAW_LEAK: oversized policy echoed to stderr")
		}
	})

	t.Run("exempt introspection commands stay usable under invalid policy", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{not-valid-json`)
		for _, args := range [][]string{
			{"--help"},
			{"version"},
			{"doctor", "--json"},
			{"policy", "manifest"},
			{"token", "--help"},
		} {
			if !isPolicyExemptCommand(args) {
				t.Fatalf("expected %v to be exempt", args)
			}
			var stdout, stderr bytes.Buffer
			if code := runCLI(args, nil, &stdout, &stderr); code != 0 {
				t.Fatalf("exempt command %v failed with code %d (stderr=%s)", args, code, stderr.String())
			}
		}
	})

	t.Run("flag smuggling does not bypass preflight", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{not-valid-json`)
		for _, args := range [][]string{
			{"token", "issue", "--help"},
			{"--json", "token", "issue", "--scope", "fs:read:./src"},
			{"token", "issue", "--scope", "doctor"},
			{"mcp", "shim", "--scope", "version", "--", "/bin/echo", "hi"},
		} {
			if isPolicyExemptCommand(args) {
				t.Fatalf("expected %v NOT to be exempt", args)
			}
			var stdout, stderr bytes.Buffer
			if code := runCLI(args, nil, &stdout, &stderr); code != ux.ExitPolicyDeny {
				t.Fatalf("non-exempt command %v expected exit %d, got %d", args, ux.ExitPolicyDeny, code)
			}
		}
	})
}

func TestCLI_BehavioralPolicyEnforcement(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CONJOINER_RUNTIME_DIR", tmp)
	t.Setenv("CONJOINER_REVOCATIONS_FILE", tmp+"/revocations.json")

	t.Run("token issue enforces max_token_ttl_seconds", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":10}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"token", "issue", "--scope", "fs:read:./src", "--ttl", "30s", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "CONJOINER_POLICY_TTL_DENIED") {
			t.Fatalf("expected TTL denial exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}
	})

	t.Run("agentpass issue enforces max_token_ttl_seconds and attenuate enforces max_delegation_depth", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":15,"max_delegation_depth":1}`)
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"agentpass", "issue", "--scope", "fs:read:./src", "--token-ttl", "30s", "--json"}, nil, &stdout, &stderr); code != ux.ExitPolicyDeny {
			t.Fatalf("expected agentpass token-ttl denial exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"agentpass", "issue", "--scope", "fs:read:./src", "--token-ttl", "10s", "--json"}, nil, &stdout, &stderr); code != 0 {
			t.Fatalf("expected valid agentpass issue exit 0, got %d stderr=%q", code, stderr.String())
		}
		parentJSON := stdout.String()

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"agentpass", "attenuate", "--parent", parentJSON, "--requested-scope", "fs:read:./src", "--json"}, nil, &stdout, &stderr); code != 0 {
			t.Fatalf("expected depth 0->1 attenuate exit 0, got %d stderr=%q", code, stderr.String())
		}
		childJSON := stdout.String()

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"agentpass", "attenuate", "--parent", childJSON, "--requested-scope", "fs:read:./src", "--json"}, nil, &stdout, &stderr); code != ux.ExitPolicyDeny {
			t.Fatalf("expected depth 1->2 attenuate denial exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}
	})

	t.Run("agentpass sub-second token-ttl and mint-token / gate exec --pass enforce max_token_ttl_seconds", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":30}`)
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"agentpass", "issue", "--scope", "tool:exec:echo", "--token-ttl", "30s", "--json"}, nil, &stdout, &stderr); code != 0 {
			t.Fatalf("expected 30s issue exit 0, got %d stderr=%q", code, stderr.String())
		}
		pass30 := stdout.String()

		t.Setenv("BONJOSKI_POLICY_CONJOINER", `{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":5}`)
		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"agentpass", "issue", "--scope", "tool:exec:echo", "--token-ttl", "500ms", "--json"}, nil, &stdout, &stderr); code == 0 {
			t.Fatalf("expected sub-second token-ttl rejection")
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"agentpass", "mint-token", "--pass", pass30, "--action", "tool:exec:echo", "--dry-run", "--json"}, nil, &stdout, &stderr); code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "CONJOINER_POLICY_TTL_DENIED") {
			t.Fatalf("expected mint-token TTL denial exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"gate", "exec", "--pass", pass30, "--tool", "echo", "--action", "print", "--dry-run", "--json"}, nil, &stdout, &stderr); code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "CONJOINER_POLICY_TTL_DENIED") {
			t.Fatalf("expected gate exec --pass TTL denial exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}
	})

	t.Run("mcp shim rejects disallowed tool calls and whitespace differential and empty allowlist", func(t *testing.T) {
		tools := []string{"read_file"}
		shim, err := mcp.NewTransportShim(mcp.Config{
			TargetCommand:   "/bin/cat",
			AllowedScopes:   []string{"tool:exec:write_file", "tool:exec:read_file"},
			AllowedMCPTools: tools,
		})
		if err != nil {
			t.Fatalf("NewTransportShim: %v", err)
		}
		tools[0] = "write_file" // mutate caller slice after construction
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{}}}` + "\n"
		var out, errBuf bytes.Buffer
		_ = shim.Run(ctx, strings.NewReader(req), &out, io.Writer(&errBuf))
		if !strings.Contains(out.String(), "CONJOINER_POLICY_TOOL_BLOCKED") {
			t.Fatalf("expected CONJOINER_POLICY_TOOL_BLOCKED after caller slice mutation, got stdout=%q stderr=%q", out.String(), errBuf.String())
		}

		// Trailing newline must NOT bypass allowlist via TrimSpace.
		var wsOut, wsErr bytes.Buffer
		wsReq := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file\n","arguments":{}}}` + "\n"
		_ = shim.Run(ctx, strings.NewReader(wsReq), &wsOut, io.Writer(&wsErr))
		if !strings.Contains(wsOut.String(), "CONJOINER_POLICY_TOOL_BLOCKED") {
			t.Fatalf("expected whitespace-padded tool blocked, got stdout=%q stderr=%q", wsOut.String(), wsErr.String())
		}

		// Non-nil empty allowlist denies ALL tools.
		emptyShim, err := mcp.NewTransportShim(mcp.Config{
			TargetCommand:   "/bin/cat",
			AllowedScopes:   []string{"tool:exec:read_file"},
			AllowedMCPTools: []string{},
		})
		if err != nil {
			t.Fatalf("NewTransportShim empty: %v", err)
		}
		var emptyOut, emptyErr bytes.Buffer
		okReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{}}}` + "\n"
		_ = emptyShim.Run(ctx, strings.NewReader(okReq), &emptyOut, io.Writer(&emptyErr))
		if !strings.Contains(emptyOut.String(), "CONJOINER_POLICY_TOOL_BLOCKED") {
			t.Fatalf("expected non-nil empty allowlist deny-all, got stdout=%q stderr=%q", emptyOut.String(), emptyErr.String())
		}
	})
}

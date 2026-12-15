package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
	"github.com/bonjoski/conjoiner/pkg/version"
)

func handleExplainCommand(args []string) {
	code := runExplain(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runExplain(args []string, stdout, stderr io.Writer) int {
	asJSON := resolveJSONFlag(args, defaultJSONOutput())
	topic := "dpop"
	topicSet := false
	for _, a := range args {
		switch {
		case a == "--json" || a == "-json" || strings.HasPrefix(a, "--json=") || strings.HasPrefix(a, "-json="):
			// handled via resolveJSONFlag (last-wins)
		case a == "--why" || a == "-why" || strings.HasPrefix(a, "--why=") || strings.HasPrefix(a, "-why="):
			// explain always renders full --why progressive disclosure
		case isHelpArg(a):
			_, _ = fmt.Fprintln(stdout, "Usage: conjoiner explain [dpop|scope|blast-radius|kill-switch|mcp] [--why] [--json]")
			return ux.ExitOK
		case strings.HasPrefix(a, "-"):
			return renderUsageErr(stderr, "CONJOINER_EXPLAIN_FLAGS", fmt.Sprintf("unknown flag %q", a), "conjoiner explain --help", asJSON, false)
		default:
			if topicSet {
				return renderUsageErr(stderr, "CONJOINER_EXPLAIN_ARGS", fmt.Sprintf("unexpected extra argument %q", a), "conjoiner explain [dpop|scope|blast-radius|kill-switch|mcp]", asJSON, false)
			}
			topic = strings.ToLower(strings.TrimSpace(a))
			topicSet = true
		}
	}

	explanations := map[string]*ux.FixForwardError{
		"dpop": {
			Tool:           "conjoiner",
			Code:           "CONJOINER_EXPLAIN_DPOP",
			Summary:        "RFC 9449 Demonstrating Proof-of-Possession (ML-DSA-87 key-bound short-lived tokens)",
			RemediationCmd: "conjoiner dpop keygen",
			WhyOneLiner:    "Binds every 30s agent task token to an ephemeral FIPS 204 ML-DSA-87 keypair so stolen tokens cannot be replayed.",
			DeepWhy:        "Standard bearer tokens can be copied from logs or environment variables and reused anywhere. Conjoiner binds token.cnf.jkt (SHA-512 JWK thumbprint) to the agent's ephemeral ML-DSA-87 DPoP keypair and enforces single-use SHA-512 JTI replay protection per RFC 9449, CNSA 2.0, and NIST SP 800-207A.",
			References:     []string{"RFC-9449", "RFC-8693", "docs/use-cases/01-ephemeral-dpop-delegation.md"},
			ExitCode:       0,
		},
		"scope": {
			Tool:           "conjoiner",
			Code:           "CONJOINER_EXPLAIN_SCOPE",
			Summary:        "Monotonic cryptographic scope attenuation (ChildScope = ParentScope ∩ RequestedScope)",
			RemediationCmd: "conjoiner token attenuate --parent \"$TOKEN_JSON\" --requested-scope \"fs:read:./src\"",
			WhyOneLiner:    "Subagents can only narrow permissions, never escalate beyond their parent's granted capabilities.",
			DeepWhy:        "When an orchestrator delegates work to subagents via RFC 8693 Token Exchange or AgentPass attenuation, Conjoiner computes the strict intersection of parent and requested scopes (including path confinement). Any superset request fails closed immediately.",
			References:     []string{"RFC-8693", "OWASP-LLM06", "docs/use-cases/02-path-restricted-attenuation.md"},
			ExitCode:       0,
		},
		"blast-radius": {
			Tool:           "conjoiner",
			Code:           "CONJOINER_EXPLAIN_BLAST_RADIUS",
			Summary:        "In-app deterministic AI blast-radius middleware (`pkg/aiboundary` HTTP & MCP adapters)",
			RemediationCmd: "go test -race ./pkg/aiboundary/...",
			WhyOneLiner:    "Enforces hard per-request tool ceilings, strict JSON schemas, and monetary caps outside the LLM loop.",
			DeepWhy:        "Prompt instructions like 'never refund more than $50' are probabilistic and bypassable via indirect prompt injection. Embedding aiboundary.WrapHTTPHandler and WrapMCPToolCall inside your own backend guarantees <0.5ms in-process enforcement of MaxToolCallsPerReq, MaxMutationCents, AllowedTools, and DisallowUnknownFields.",
			References:     []string{"OWASP-LLM01", "OWASP-LLM06", "docs/use-cases/02-in-app-ai-blast-radius-middleware.md"},
			ExitCode:       0,
		},
		"kill-switch": {
			Tool:           "conjoiner",
			Code:           "CONJOINER_EXPLAIN_KILL_SWITCH",
			Summary:        "1-flip atomic read-only kill-switch (`BlastRadiusPolicy.SetReadOnly(true)`)",
			RemediationCmd: "conjoiner explain blast-radius --why",
			WhyOneLiner:    "Instantly pauses mutating AI tools (HTTP 503 / ErrReadOnlyKillSwitch) while keeping read-only routes live.",
			DeepWhy:        "Backed by lock-free sync/atomic.Bool, flipping policy.SetReadOnly(true) degrades mutating AI tool handlers immediately across concurrent goroutines with zero service restart and zero impact on read-only AI tools or deterministic REST/gRPC endpoints.",
			References:     []string{"OWASP-LLM06", "docs/use-cases/02-in-app-ai-blast-radius-middleware.md"},
			ExitCode:       0,
		},
		"mcp": {
			Tool:           "conjoiner",
			Code:           "CONJOINER_EXPLAIN_MCP",
			Summary:        "Deterministic MCP transport shim, manifest auditing, and in-app tool call wrapper",
			RemediationCmd: "conjoiner mcp audit --manifest ./mcp.json",
			WhyOneLiner:    "Separates probabilistic LLM tool selection from deterministic scope checks, secret scrubbing, and repo confinement.",
			DeepWhy:        "Conjoiner protects MCP servers at two complementary layers: (1) local STDIO transport shim (`conjoiner mcp shim`) enforcing DPoP tokens, hardware presence, and outbound secret scrubbing, and (2) in-process `aiboundary.WrapMCPToolCall` validating strict JSON schemas and BlastRadiusPolicy bounds inside your own Go MCP server.",
			References:     []string{"OWASP-LLM06", "CWE-22", "docs/use-cases/02-in-app-ai-blast-radius-middleware.md"},
			ExitCode:       0,
		},
	}

	entry, ok := explanations[topic]
	if !ok {
		ffe := &ux.FixForwardError{
			Tool:           "conjoiner",
			Code:           "CONJOINER_EXPLAIN_UNKNOWN_TOPIC",
			Summary:        fmt.Sprintf("Unknown explain topic %q", topic),
			RemediationCmd: "conjoiner explain dpop",
			WhyOneLiner:    "Available topics: dpop, scope, blast-radius, kill-switch, mcp.",
			DeepWhy:        "Run `conjoiner explain <topic>` with one of: dpop, scope, blast-radius, kill-switch, mcp.",
			ExitCode:       ux.ExitUsageErr,
		}
		_ = ffe.Render(stderr, asJSON, true)
		return ux.ExitUsageErr
	}

	if err := entry.Render(stdout, asJSON, true); err != nil {
		return 1
	}
	return 0
}

func handleStatusCommand(args []string) {
	code := runStatusIO(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runStatus(args []string, stdout io.Writer) int {
	return runStatusIO(args, stdout, io.Discard)
}

func runStatusIO(args []string, stdout, stderr io.Writer) int {
	asJSON := resolveJSONFlag(args, defaultJSONOutput())
	showWhy := resolveBoolFlag(args, "why")
	allSessions := resolveBoolFlag(args, "all-sessions")
	for _, a := range args {
		switch {
		case a == "--json" || a == "-json" || a == "--all-sessions" || a == "-all-sessions":
			// handled via flags
		case strings.HasPrefix(a, "--all-sessions=") || strings.HasPrefix(a, "-all-sessions="):
			v := a[strings.IndexByte(a, '=')+1:]
			if _, err := strconv.ParseBool(v); err != nil {
				return renderUsageErr(stderr, "CONJOINER_STATUS_FLAGS", fmt.Sprintf("invalid boolean value %q for --all-sessions", v), "conjoiner status [--why] [--json] [--all-sessions]", asJSON, showWhy)
			}
		case strings.HasPrefix(a, "--json=") || strings.HasPrefix(a, "-json="):
			v := a[strings.IndexByte(a, '=')+1:]
			if _, err := strconv.ParseBool(v); err != nil {
				return renderUsageErr(stderr, "CONJOINER_STATUS_FLAGS", fmt.Sprintf("invalid boolean value %q for --json", v), "conjoiner status [--why] [--json] [--all-sessions]", asJSON, showWhy)
			}
		case a == "--why" || a == "-why":
			// handled via resolveBoolFlag
		case strings.HasPrefix(a, "--why=") || strings.HasPrefix(a, "-why="):
			v := a[strings.IndexByte(a, '=')+1:]
			if _, err := strconv.ParseBool(v); err != nil {
				return renderUsageErr(stderr, "CONJOINER_STATUS_FLAGS", fmt.Sprintf("invalid boolean value %q for --why", v), "conjoiner status [--why] [--json] [--all-sessions]", asJSON, showWhy)
			}
		case isHelpArg(a):
			_, _ = fmt.Fprintln(stdout, "Usage: conjoiner status [--why] [--json] [--all-sessions]")
			return ux.ExitOK
		case strings.HasPrefix(a, "-"):
			return renderUsageErr(stderr, "CONJOINER_STATUS_FLAGS", fmt.Sprintf("unknown flag %q", a), "conjoiner status [--why] [--json] [--all-sessions]", asJSON, showWhy)
		default:
			return renderUsageErr(stderr, "CONJOINER_STATUS_ARGS", fmt.Sprintf("unexpected argument %q", a), "conjoiner status [--why] [--json] [--all-sessions]", asJSON, showWhy)
		}
	}

	runtimeDir, _ := resolveConjoinerRuntimeDir()
	revPath := getRevocationsFilePath()
	sessID := resolveActiveSessionID()
	activeRevCount := token.DefaultRevocationStore.ActiveRevocationsCount()
	if revPath != "" {
		scopedStore := token.NewMemoryRevocationStore()
		filterSess := sessID
		if allSessions {
			filterSess = ""
		}
		if err := token.LoadScopedRevocationsFromFile(scopedStore, revPath, filterSess); err == nil {
			activeRevCount = scopedStore.ActiveRevocationsCount()
		}
	}

	status := map[string]any{
		"tool":               "conjoiner",
		"version":            version.Version,
		"mode":               "local-sovereign-broker",
		"runtime_dir":        runtimeDir,
		"session_id":         sessID,
		"all_sessions":       allSessions,
		"strict_mode":        isConjoinerStrictMode(),
		"revocations_file":   revPath,
		"active_revocations": activeRevCount,
		"aiboundary_ready":   true,
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(status)
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "✓ conjoiner %s (local sovereign broker & in-app aiboundary library ready)\n", version.Version)
	if runtimeDir != "" {
		_, _ = fmt.Fprintf(stdout, "  Runtime Dir: %s | Session: %s | Active Revocations: %d\n",
			ux.SanitizeSingleLine(runtimeDir), ux.SanitizeSingleLine(sessID), activeRevCount)
	}
	if showWhy {
		_, _ = fmt.Fprintln(stdout, "  Why: Conjoiner runs 100% locally on your workstation using RFC 9449 DPoP keys and in-process aiboundary middleware (zero cloud IdP or inline proxy required).")
	}
	return 0
}

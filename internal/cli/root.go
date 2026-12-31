package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/ux"
	"github.com/bonjoski/conjoiner/pkg/version"
)

// Run executes the Conjoiner CLI for the given binary invocation name and arguments.
func Run(ctx context.Context, exeName string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if filepath.Base(exeName) == "mcp-conjoiner-proxy" {
		if preCode := startupPolicyPreflight(append([]string{"mcp-proxy"}, args...), stderr); preCode != 0 {
			return preCode
		}
		if err := initRevocations(); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error loading revocations store: %v\n", err)
			return ux.ExitPolicyDeny
		}
		return runMCPShimCommand(ctx, args, stdin, stdout, stderr)
	}
	return runCLIWithContext(ctx, args, stdin, stdout, stderr)
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runCLIWithContext(context.Background(), args, stdin, stdout, stderr)
}

func runCLIWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return ux.ExitOK
	}
	if preCode := startupPolicyPreflight(args, stderr); preCode != 0 {
		return preCode
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "token", "agentpass", "pass", "dpop", "gate", "run", "exec", "mandate", "ledger", "mcp", "mcp-shim", "mcp-proxy", "status":
		if err := initRevocations(); err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_REVOCATIONS_LOAD_FAILED", fmt.Sprintf("Failed loading revocations store: %v", err), "conjoiner doctor", "Revocation store failed integrity or symlink checks; refusing fail-open execution.", "dpop", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
		}
	}
	switch sub {
	case "token":
		return runTokenCommand(ctx, rest, stdin, stdout, stderr)
	case "agentpass", "pass":
		return runAgentPassCommand(ctx, rest, stdin, stdout, stderr)
	case "dpop":
		return runDPoPCommand(rest, stdout, stderr)
	case "gate":
		return runGateCommand(ctx, rest, stdin, stdout, stderr)
	case "run", "exec":
		return runGateCommand(ctx, append([]string{"exec"}, rest...), stdin, stdout, stderr)
	case "mandate":
		return runMandateCommand(ctx, rest, stdout, stderr)
	case "ledger":
		return runLedgerCommand(rest, stdout, stderr)
	case "doctor":
		return runDoctorCommand(rest, stdout, stderr)
	case "completion":
		return runCompletionCommand(rest, stdout, stderr)
	case "mcp":
		return runMCPCommand(ctx, rest, stdin, stdout, stderr)
	case "mcp-shim", "mcp-proxy":
		return runMCPShimCommand(ctx, rest, stdin, stdout, stderr)
	case "explain":
		return runExplain(rest, stdout, stderr)
	case "policy":
		return runPolicyIO(rest, stdin, stdout, stderr)
	case "status":
		return runStatusIO(rest, stdout, stderr)
	case "version", "--version", "-v":
		return runVersionCommand(rest, stdout, stderr)
	case "help", "--help", "-h":
		printUsage(stdout)
		return ux.ExitOK
	default:
		return renderUnknownRootArg(sub, args, stderr)
	}
}

func renderUnknownRootArg(sub string, args []string, stderr io.Writer) int {
	asJSON := resolveJSONFlag(args, defaultJSONOutput())
	showWhy := resolveBoolFlag(args, "why")
	if strings.HasPrefix(sub, "-") {
		ffe := &ux.FixForwardError{
			Tool:           "conjoiner",
			Code:           "CONJOINER_UNKNOWN_FLAG",
			Summary:        fmt.Sprintf("Unknown flag %q", sub),
			RemediationCmd: "conjoiner --help",
			WhyOneLiner:    "Place subcommand flags after the command name (e.g. `conjoiner status --json`).",
			ExitCode:       ux.ExitUsageErr,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ux.ExitUsageErr
	}
	ffe := &ux.FixForwardError{
		Tool:           "conjoiner",
		Code:           "CONJOINER_UNKNOWN_COMMAND",
		Summary:        fmt.Sprintf("Unknown command %q", sub),
		RemediationCmd: "conjoiner --help",
		WhyOneLiner:    "Run `conjoiner explain dpop` or `conjoiner --help` to see available local commands.",
		DeepWhy:        "Available commands: run, agentpass, token, dpop, gate, mandate, mcp, ledger, doctor, explain, policy, status, completion, version, help.",
		ExitCode:       ux.ExitUsageErr,
	}
	_ = ffe.Render(stderr, asJSON, showWhy)
	return ux.ExitUsageErr
}

func isPolicyExemptCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := args[0]
	var sub string
	if len(args) > 1 {
		sub = args[1]
	}
	switch cmd {
	case "help", "-h", "-help", "--help", "version", "-v", "-version", "--version", "doctor":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "help" || sub == "-h" || sub == "-help" || sub == "--help"
	}
	if len(args) == 2 && (sub == "-h" || sub == "-help" || sub == "--help") {
		switch cmd {
		case "token", "agentpass", "pass", "dpop", "gate", "run", "exec", "mandate", "ledger", "mcp", "mcp-shim", "mcp-proxy", "status", "explain", "completion":
			return true
		}
	}
	return false
}

func renderInvalidPolicyError(args []string, stderr io.Writer, pErr error) int {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	ffe := &ux.FixForwardError{
		Tool:           "conjoiner",
		Code:           "CONJOINER_POLICY_INVALID",
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "conjoiner policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_CONJOINER failed fail-closed PPMS v1 schema validation at startup.",
		ExitCode:       ux.ExitPolicyDeny,
	}
	_ = ffe.Render(stderr, resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	return ux.ExitPolicyDeny
}

func startupPolicyPreflight(args []string, stderr io.Writer) int {
	if isPolicyExemptCommand(args) {
		return 0
	}
	if _, _, pErr := epvp.LoadFromEnv(); pErr != nil {
		return renderInvalidPolicyError(args, stderr, pErr)
	}
	return 0
}

func runVersionCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := fs.Bool("json", defaultJSONOutput(), "Output version provenance as JSON")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, "Usage: conjoiner version [--json]", "CONJOINER_VERSION_FLAGS", "conjoiner version --json"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_VERSION_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "conjoiner version [--json]", *asJSON, *showWhy)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]string{
			"tool":       "conjoiner",
			"version":    version.Version,
			"commit":     buildCommit(),
			"go_version": runtime.Version(),
			"os_arch":    runtime.GOOS + "/" + runtime.GOARCH,
		})
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "conjoiner version %s (Go NIST Agentic IAM Broker)\n", version.Version)
	return ux.ExitOK
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `Conjoiner %s: Sovereign Agentic IAM Broker & Policy Gateway (FIPS 204 ML-DSA-87)

Usage:
  conjoiner <command> [subcommand] [flags]

Core Execution & Identity:
  run        Run a command through the policy gate (alias for gate exec)
  gate       Deterministic policy gateway execution (exec [--dry-run])
  agentpass  Accountable, human-supervised AgentPass sessions (issue, attenuate, verify, mint-token, exec)
  token      Manage ML-DSA-87 DPoP task tokens (issue, attenuate, verify, revoke [--all-sessions])
  dpop       Manage ephemeral FIPS 204 ML-DSA-87 DPoP keypairs (keygen)

MCP, Mandate & Ledger Security:
  mcp        MCP transport shim, schema pinning, OAuth SSRF check & manifest auditing (shim, pin, oauth-check, audit)
  mandate    Compile natural language security mandates into bounded capability scopes (compile --ceiling ...)
  ledger     Verify SHA-512 hash-chained ML-DSA-87 WAL intent ledgers (verify)
  policy     Inspect or validate PPMS/EPVP policy manifests (manifest, validate)

Diagnostics & Help:
  doctor     Verify/repair runtime dir (0700), broker key (0600), and session posture [--json] [--fix]
  status     Show local Conjoiner broker, session scope, and revocation readiness [--why] [--json]
  explain    Explain security concepts (dpop, scope, blast-radius, kill-switch, mcp) [--why] [--json]
  completion Generate shell completion scripts (bash, zsh, fish)
  version    Display Conjoiner version and build provenance [--json]

Start Here:
  1. conjoiner doctor --fix
  2. TOKEN_JSON=$(conjoiner token issue --scope "fs:read:./src" --ttl 30s)
  3. conjoiner mandate compile --ceiling "fs:read:./src" "read files in ./src"

Exit Codes:
  0  ok | 1  runtime error | 2  usage/flag error | 10  DPoP/scope/ledger/policy denial

Run `+"`conjoiner <command> --help`"+` for subcommand usage and flags.
`, version.Version)
}

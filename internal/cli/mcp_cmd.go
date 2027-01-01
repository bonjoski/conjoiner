package cli

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/mcp"
	"github.com/bonjoski/conjoiner/pkg/mcp/guard"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
	"github.com/bonjoski/kit/logging"
)

func runMCPShimCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	shimCmd := flag.NewFlagSet("mcp shim", flag.ContinueOnError)
	scopeFlag := shimCmd.String("scope", "", "Comma-separated allowed scopes (or set CONJOINER_SCOPES)")
	tokenFlag := shimCmd.String("token", "", "Signed Conjoiner TaskToken JWT (or set CONJOINER_TOKEN)")
	noRedactFlag := shimCmd.Bool("no-redact", false, "Disable outbound secret output redaction")
	scrubSecretsFlag := shimCmd.Bool("scrub-secrets", true, "Enable outbound secret finding scrubbing on tool output (default: true)")
	requirePresenceFlag := shimCmd.Bool("require-hardware-presence", false, "Enforce zero-background-authority hardware presence gate")
	manifestFlag := shimCmd.String("workflow-manifest", "", "Path to workflow manifest JSON for scope attenuation")
	enforceManifestFlag := shimCmd.Bool("enforce-workflow-manifest", false, "Fail closed if workflow manifest is missing")
	auditLogFlag := shimCmd.String("audit-log", "", "Path to append-only audit log file")
	schemaPinsFlag := shimCmd.String("schema-pins", "", "Path to canonical JCS SHA-512 MCP tool pin manifest (or set CONJOINER_MCP_PINS_FILE)")
	serverIDFlag := shimCmd.String("server-id", "", "Logical MCP server ID for schema pin lookup (or set CONJOINER_MCP_SERVER_ID)")
	enforcePinsFlag := shimCmd.Bool("enforce-schema-pins", false, "Fail closed if MCP schema pin manifest is missing")
	targetCmdFlag := shimCmd.String("target-command", "", "Target command to execute (alternative to -- <command>)")
	logFormatFlag := shimCmd.String("log-format", "json", "Structured log format on stderr (json|text)")
	logLevelFlag := shimCmd.String("log-level", "info", "Structured log level (debug|info|warn|error)")
	_ = shimCmd.Bool("stdin", false, "Read JSON-RPC from standard input")
	asJSON := shimCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := shimCmd.Bool("why", false, "Show deep explanation on error")

	flagArgs, targetArgs := splitDashDash(args)
	const shimUsage = "Usage: conjoiner mcp shim [flags] -- <target-command> [args...]\n   or: mcp-conjoiner-proxy [flags] -- <target-command> [args...]"
	if code, ok := parseConjoinerFlags(shimCmd, flagArgs, stdout, stderr, shimUsage, "CONJOINER_MCP_SHIM_FLAGS", "conjoiner mcp shim --help"); !ok {
		return code
	}

	logger, logErr := newConjoinerMCPLogger(*logFormatFlag, *logLevelFlag, stderr)
	if logErr != nil {
		return renderUsageErr(stderr, "CONJOINER_MCP_SHIM_INVALID_LOG_FLAG", logErr.Error(), "conjoiner mcp shim --help", *asJSON, *showWhy)
	}
	slog.SetDefault(logger)

	if len(targetArgs) == 0 {
		if strings.TrimSpace(*targetCmdFlag) != "" {
			targetArgs = strings.Fields(strings.TrimSpace(*targetCmdFlag))
		} else {
			targetArgs = shimCmd.Args()
		}
	}
	if len(targetArgs) == 0 {
		return renderUsageErr(stderr, "CONJOINER_MCP_SHIM_MISSING_TARGET", "target command is required after '--' delimiter", "conjoiner mcp shim --scope tool:exec:read -- <target-command>", *asJSON, *showWhy)
	}

	policyMCPTools, code := loadPolicyMCPTools(args, stderr)
	if code != 0 {
		return code
	}

	tokStr := extractTokenString(*tokenFlag, "access_token")
	cfg := mcp.Config{
		TargetCommand:           targetArgs[0],
		TargetArgs:              targetArgs[1:],
		AllowedScopes:           splitScopes(*scopeFlag),
		AllowedMCPTools:         policyMCPTools,
		Token:                   tokStr,
		SessionID:               resolveActiveSessionID(),
		BrokerPubKey:            resolveShimBrokerPubKey(tokStr),
		ScrubSecrets:            *scrubSecretsFlag && !*noRedactFlag,
		RequireHardwarePresence: *requirePresenceFlag,
		WorkflowManifestPath:    *manifestFlag,
		EnforceWorkflowManifest: *enforceManifestFlag,
		AuditLogPath:            *auditLogFlag,
		SchemaPinsPath:          *schemaPinsFlag,
		ServerID:                *serverIDFlag,
		EnforceSchemaPins:       *enforcePinsFlag,
		RevocationStore:         token.DefaultRevocationStore,
	}

	shim, err := mcp.NewTransportShim(cfg)
	if err != nil {
		if errors.Is(err, mcp.ErrMissingAuthorization) || errors.Is(err, mcp.ErrInvalidShimToken) || errors.Is(err, attenuation.ErrManifestRequired) || errors.Is(err, mcp.ErrInvalidPinConfig) {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_SHIM_AUTH_DENIED", fmt.Sprintf("Failed to initialize MCP shim: %v", err), "conjoiner explain mcp --why", "MCP shim enforces fail-closed TokenScope ∩ FlagScope attenuation, valid authorization, and optional schema-hash pins.", "mcp", *asJSON, *showWhy)
		}
		logger.ErrorContext(ctx, "failed to initialize mcp shim", slog.String("error", err.Error()))
		return ux.ExitGeneralErr
	}

	logger.InfoContext(ctx, "starting conjoiner mcp stdio shim", slog.String("target", cfg.TargetCommand))
	if err := shim.Run(ctx, stdin, stdout, stderr); err != nil && !errors.Is(err, context.Canceled) {
		logger.ErrorContext(ctx, "mcp shim runtime error", slog.String("error", err.Error()))
		return ux.ExitGeneralErr
	}
	return ux.ExitOK
}

func newConjoinerMCPLogger(rawFormat, rawLevel string, stderr io.Writer) (*slog.Logger, error) {
	if stderr == os.Stdout {
		return nil, errors.New("refusing to bind MCP logger to stdout")
	}
	format := strings.ToLower(strings.TrimSpace(rawFormat))
	if format != "json" && format != "text" {
		return nil, fmt.Errorf("invalid --log-format %q (allowed: json, text)", rawFormat)
	}
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(rawLevel)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q (allowed: debug, info, warn, error)", rawLevel)
	}
	if stderr == nil || stderr == os.Stderr {
		if format == "json" {
			return logging.NewStdioMCPLogger(lvl), nil
		}
		return logging.NewLogger(logging.Config{
			Format: "text",
			Level:  lvl,
			Writer: os.Stderr,
		}), nil
	}
	return logging.NewLogger(logging.Config{
		Format: format,
		Level:  lvl,
		Writer: stderr,
	}), nil
}

func splitDashDash(args []string) ([]string, []string) {
	for i, a := range args {
		if a == "--" {
			var tail []string
			if i+1 < len(args) {
				tail = args[i+1:]
			}
			return args[:i], tail
		}
	}
	return args, nil
}

func loadPolicyMCPTools(args []string, stderr io.Writer) ([]string, int) {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return nil, renderInvalidPolicyError(args, stderr, envErr)
	}
	if !epvpActive {
		return nil, 0
	}
	if epvpPol.AllowedMCPTools == nil {
		return []string{}, 0
	}
	out := make([]string, len(epvpPol.AllowedMCPTools))
	copy(out, epvpPol.AllowedMCPTools)
	return out, 0
}

func resolveShimBrokerPubKey(tokStr string) *mldsa.PublicKey {
	// Only fall back to local broker key storage when CONJOINER_BROKER_PUBKEY is NOT pinned,
	// so least-privilege public-key-only verification is never shadowed by $HOME/.conjoiner/broker.mldsa87.key.
	if (tokStr != "" || strings.TrimSpace(os.Getenv("CONJOINER_TOKEN")) != "") &&
		strings.TrimSpace(os.Getenv("CONJOINER_BROKER_PUBKEY")) == "" {
		if pubKey, kErr := resolveBrokerPublicKey(); kErr == nil {
			return pubKey
		}
	}
	return nil
}

func runMCPCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const mcpUsage = `Usage: conjoiner mcp <shim|audit|pin|oauth-check> [flags]

Subcommands:
  shim         Transparent MCP STDIO transport shim & DPoP tool gateway
  audit        Audit MCP registry manifests for SSRF or poisoned upstreams
  pin          Compute, store, or verify canonical JCS SHA-512 MCP tool schema pins
  oauth-check  Verify pinned OAuth issuer discovery and return URLs against SSRF

Run ` + "`conjoiner mcp <subcommand> --help`" + ` for detailed flags.`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_MCP_SUBCOMMAND", "mcp subcommand is required (shim, audit, pin, oauth-check)", "conjoiner mcp --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, mcpUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "audit":
		return runMCPAuditCommand(ctx, args[1:], stdout, stderr)
	case "shim":
		return runMCPShimCommand(ctx, args[1:], stdin, stdout, stderr)
	case "pin":
		return runMCPPinCommand(args[1:], stdin, stdout, stderr)
	case "oauth-check":
		return runMCPOAuthCheckCommand(ctx, args[1:], stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_MCP_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown mcp subcommand %q", args[0]), "conjoiner mcp --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func runMCPAuditCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	auditCmd := flag.NewFlagSet("mcp audit", flag.ContinueOnError)
	manifestPath := auditCmd.String("manifest", "", "Path to MCP registry manifest JSON file")
	purge := auditCmd.Bool("purge", false, "Purge detected poisoned or SSRF upstream entries from the manifest")
	dryRun := auditCmd.Bool("dry-run", false, "Simulate purge without writing changes")
	outputJSON := auditCmd.Bool("json", defaultJSONOutput(), "Emit audit results as JSON")
	showWhy := auditCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(auditCmd, args, stdout, stderr, "Usage: conjoiner mcp audit --manifest <path> [--purge] [--dry-run] [--json]", "CONJOINER_MCP_AUDIT_FLAGS", "conjoiner mcp audit --manifest ./mcp.json"); !ok {
		return code
	}
	if auditCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_MCP_AUDIT_ARGS", fmt.Sprintf("unexpected argument %q", auditCmd.Arg(0)), "conjoiner mcp audit --manifest ./mcp.json", *outputJSON, *showWhy)
	}
	if *manifestPath == "" {
		return renderUsageErr(stderr, "CONJOINER_MCP_AUDIT_MISSING_MANIFEST", "--manifest <path> is required", "conjoiner mcp audit --manifest ./mcp.json", *outputJSON, *showWhy)
	}

	auditor := guard.NewRegistryAuditor(nil, nil)
	report, err := auditor.AuditManifest(ctx, *manifestPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Audit failed: %v\n", err)
		return ux.ExitGeneralErr
	}

	if *purge {
		result, err := auditor.PurgePoisonedEntries(ctx, *manifestPath, *dryRun)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Purge failed: %v\n", err)
			return ux.ExitGeneralErr
		}
		if *outputJSON {
			out, _ := json.MarshalIndent(result, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(out))
		} else {
			_, _ = fmt.Fprintf(stdout, "Purge complete for %s (dry-run: %v)\n", result.ManifestPath, result.DryRun)
			_, _ = fmt.Fprintf(stdout, "Purged entries: %d\n", result.PurgedCount)
			if result.BackupPath != "" {
				_, _ = fmt.Fprintf(stdout, "Backup saved to: %s\n", result.BackupPath)
			}
		}
		return ux.ExitOK
	}

	if *outputJSON {
		out, _ := json.MarshalIndent(report, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(out))
		if len(report.PoisonedEntries) > 0 {
			return ux.ExitPolicyDeny
		}
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "MCP Registry Manifest Audit: %s\n", report.ManifestPath)
	_, _ = fmt.Fprintf(stdout, "Total Servers:    %d\n", report.TotalServers)
	_, _ = fmt.Fprintf(stdout, "Valid Servers:    %d\n", report.ValidServers)
	_, _ = fmt.Fprintf(stdout, "Poisoned Servers: %d\n", report.PoisonedServers)
	if len(report.PoisonedEntries) > 0 {
		_, _ = fmt.Fprintln(stdout, "\nPoisoned / SSRF-Vulnerable Upstreams:")
		for _, entry := range report.PoisonedEntries {
			ipInfo := ""
			if entry.IP != "" {
				ipInfo = fmt.Sprintf(" [%s]", entry.IP)
			}
			_, _ = fmt.Fprintf(stdout, "  - %s: %s%s (%s)\n", entry.ServerKey, entry.URL, ipInfo, entry.Reason)
		}
		return ux.ExitPolicyDeny
	}
	_, _ = fmt.Fprintln(stdout, "\nManifest is clean: zero SSRF or metadata upstreams detected.")
	return ux.ExitOK
}

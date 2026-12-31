package cli

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/agentpass"
	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/gateway"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

type dryRunToolExecutor struct{}

func (d *dryRunToolExecutor) Execute(_ context.Context, _ gateway.ExecutionContext) (*gateway.ExecutionResult, error) {
	return &gateway.ExecutionResult{ExitCode: 0}, nil
}

type gateExecOptions struct {
	token           string
	pass            string
	dpop            string
	tool            string
	action          string
	resource        string
	manifest        string
	dryRun          bool
	auditLog        string
	requireHardware bool
	asJSON          bool
	showWhy         bool
	remainingArgs   []string
}

func runGateCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const gateUsage = `Usage: conjoiner gate exec (--pass <agentpass|-> | --token <jwt|-> --dpop <proof>) --tool <tool> --action <action> [--dry-run] [--audit-log <path>] [--require-hardware-presence] [-- <args...>]

Subcommands:
  exec  Execute an allowlisted tool through the deterministic policy gateway`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_GATE_SUBCOMMAND", "gate subcommand is required (exec)", "conjoiner gate --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, gateUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "exec":
		return runGateExec(ctx, args, stdin, stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_GATE_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown gate subcommand %q", args[0]), "conjoiner gate --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func runGateExec(ctx context.Context, fullArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, code, ok := parseGateExecOptions(fullArgs[1:], stdin, stdout, stderr)
	if !ok {
		return code
	}

	brokerPubKey, brokerKeys, code := resolveGateBrokerKeys(opts.pass != "" && opts.token == "", stderr)
	if code != 0 {
		return code
	}

	var workflowManifest *attenuation.WorkflowManifest
	if opts.manifest != "" {
		var mErr error
		workflowManifest, mErr = attenuation.LoadWorkflowManifest(opts.manifest)
		if mErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error loading workflow manifest: %v\n", mErr)
			return ux.ExitGeneralErr
		}
	}

	now := time.Now()
	if code := prepareGateCredentials(ctx, fullArgs, &opts, brokerPubKey, brokerKeys, now, stderr); code != 0 {
		return code
	}

	return executeGateAndReport(ctx, &opts, brokerPubKey, workflowManifest, now, stdout, stderr)
}

func parseGateExecOptions(args []string, stdin io.Reader, stdout, stderr io.Writer) (gateExecOptions, int, bool) {
	execCmd := flag.NewFlagSet("gate exec", flag.ContinueOnError)
	tokFlag := execCmd.String("token", "", "Task token JWT or '-' for stdin")
	passFlag := execCmd.String("pass", "", "AgentPass JWT string, JSON, or '-' for stdin (auto-mints 30s token & evaluates hardware gate)")
	dpopFlag := execCmd.String("dpop", "", "DPoP proof JWT")
	toolFlag := execCmd.String("tool", "", "Tool name (e.g. echo, git)")
	actionFlag := execCmd.String("action", "", "Tool action (e.g. print, status)")
	resFlag := execCmd.String("resource", "", "Target resource")
	manifestFlag := execCmd.String("workflow-manifest", "", "Path to workflow manifest JSON for scope attenuation")
	dryRunFlag := execCmd.Bool("dry-run", false, "Validate policy, DPoP, and scope without executing the target command")
	auditLogFlag := execCmd.String("audit-log", "", "Append structured execution audit entry (0600, symlink-safe)")
	reqHardwareFlag := execCmd.Bool("require-hardware-presence", false, "Require Locksmith/hardware presence step-up before execution")
	asJSON := execCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := execCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(execCmd, args, stdout, stderr, "Usage: conjoiner gate exec (--pass <agentpass|-> | --token <jwt|-> --dpop <proof>) --tool <tool> --action <action> [--workflow-manifest <path>] [--dry-run] [--audit-log <path>] [--require-hardware-presence] [-- <args...>]", "CONJOINER_GATE_EXEC_FLAGS", "conjoiner gate exec --help"); !ok {
		return gateExecOptions{}, code, false
	}
	if *toolFlag == "" || *actionFlag == "" || (*tokFlag == "" && *passFlag == "") {
		return gateExecOptions{}, renderUsageErr(stderr, "CONJOINER_GATE_MISSING_ARGS", "--tool, --action, and either --pass or (--token and --dpop) are required", "conjoiner gate exec --help", *asJSON, *showWhy), false
	}
	if *passFlag != "" && *tokFlag != "" && *passFlag == "-" && *tokFlag == "-" {
		return gateExecOptions{}, renderUsageErr(stderr, "CONJOINER_GATE_STDIN_COLLISION", "cannot read both --pass and --token from stdin ('-')", "conjoiner gate exec --help", *asJSON, *showWhy), false
	}

	passVal, pErr := resolveValueOrStdin(*passFlag, stdin, "--pass")
	if pErr != nil {
		return gateExecOptions{}, renderUsageErr(stderr, "CONJOINER_GATE_MISSING_ARGS", pErr.Error(), "conjoiner gate exec --help", *asJSON, *showWhy), false
	}
	tokVal, tErr := resolveValueOrStdin(*tokFlag, stdin, "--token")
	if tErr != nil {
		return gateExecOptions{}, renderUsageErr(stderr, "CONJOINER_GATE_MISSING_ARGS", tErr.Error(), "conjoiner gate exec --help", *asJSON, *showWhy), false
	}

	return gateExecOptions{
		token:           tokVal,
		pass:            passVal,
		dpop:            *dpopFlag,
		tool:            *toolFlag,
		action:          *actionFlag,
		resource:        *resFlag,
		manifest:        *manifestFlag,
		dryRun:          *dryRunFlag,
		auditLog:        *auditLogFlag,
		requireHardware: *reqHardwareFlag,
		asJSON:          *asJSON,
		showWhy:         *showWhy,
		remainingArgs:   execCmd.Args(),
	}, 0, true
}

func resolveGateBrokerKeys(needPrivate bool, stderr io.Writer) (*mldsa.PublicKey, *RootKeyStorage, int) {
	if needPrivate {
		brokerKeys, err := getOrGenerateBrokerKeys()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
			return nil, nil, ux.ExitGeneralErr
		}
		return brokerKeys.PublicKey, brokerKeys, 0
	}
	brokerPubKey, err := resolveBrokerPublicKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return nil, nil, ux.ExitGeneralErr
	}
	return brokerPubKey, nil, 0
}

func prepareGateCredentials(ctx context.Context, fullArgs []string, opts *gateExecOptions, brokerPubKey *mldsa.PublicKey, brokerKeys *RootKeyStorage, now time.Time, stderr io.Writer) int {
	if opts.pass != "" && opts.token == "" {
		return mintGateTokenFromAgentPass(ctx, fullArgs, opts, brokerPubKey, brokerKeys, now, stderr)
	}
	if opts.requireHardware {
		gate := agentpass.NewHardwareGate()
		toolAction := fmt.Sprintf("tool:exec:%s:%s", opts.tool, opts.action)
		if err := gate.CheckAndAuthorize(ctx, &agentpass.AgentPass{
			SessionID:       resolveActiveSessionID(),
			RequireHardware: true,
		}, toolAction); err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_HARDWARE_GATE_DENIED", fmt.Sprintf("Hardware gate authorization failed: %v", err), "conjoiner explain dpop --why", "Hardware presence authorization was denied or unavailable.", "dpop", opts.asJSON, opts.showWhy)
		}
	}
	return 0
}

func mintGateTokenFromAgentPass(ctx context.Context, fullArgs []string, opts *gateExecOptions, brokerPubKey *mldsa.PublicKey, brokerKeys *RootKeyStorage, now time.Time, stderr io.Writer) int {
	passJWT := extractTokenString(opts.pass, "agentpass_token")
	pass, err := agentpass.Verify(passJWT, brokerPubKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_INVALID", fmt.Sprintf("Error verifying AgentPass: %v", err), "conjoiner agentpass issue --scope <scopes>", "AgentPass signature or expiry check failed.", "dpop", opts.asJSON, opts.showWhy)
	}
	if sErr := enforceSessionIsolation(pass.SessionID); sErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "AgentPass bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", opts.asJSON, opts.showWhy)
	}
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(fullArgs, stderr, envErr)
	}
	if epvpActive {
		if ttlErr := epvpPol.CheckTokenTTL(effectivePassToolTTL(pass)); ttlErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "AgentPass token_ttl exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", opts.asJSON, opts.showWhy)
		}
	}

	actionToMint, ok := resolvePermittedGateAction(pass, opts.tool, opts.action)
	if !ok {
		return renderPolicyDeny(stderr, "CONJOINER_SCOPE_DENIED", fmt.Sprintf("Gateway Rejection: tool '%s' (action: '%s') is not permitted under AgentPass scope [%s]", opts.tool, opts.action, strings.Join(pass.Scope, ", ")), "conjoiner explain scope --why", "Requested tool action is outside the AgentPass granted scopes.", "scope", opts.asJSON, opts.showWhy)
	}
	if opts.requireHardware {
		pass.RequireHardware = true
	}
	if hwErr := agentpass.NewHardwareGate().CheckAndAuthorize(ctx, pass, actionToMint); hwErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_HARDWARE_GATE_DENIED", fmt.Sprintf("Hardware gate authorization failed: %v", hwErr), "conjoiner explain dpop --why", "Hardware presence authorization was denied or unavailable.", "dpop", opts.asJSON, opts.showWhy)
	}

	dpopKey, err := token.GenerateDPoPKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error generating tool DPoP key: %v\n", err)
		return ux.ExitGeneralErr
	}
	defer dpopKey.Zeroize()

	mintPass := *pass
	mintPass.DPoPThumbprint = dpopKey.Thumbprint()
	_, signedTok, err := agentpass.MintToolToken(&mintPass, actionToMint, brokerKeys.PrivateKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_MINT_TOKEN_DENIED", fmt.Sprintf("Error minting tool execution token: %v", err), "conjoiner explain scope --why", "Tool execution token could not be minted under current pass constraints.", "scope", opts.asJSON, opts.showWhy)
	}
	proof, err := dpopKey.CreateProof("EXEC", fmt.Sprintf("tool://%s", opts.tool), signedTok)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error creating DPoP proof: %v\n", err)
		return ux.ExitGeneralErr
	}
	opts.token = signedTok
	opts.dpop = proof
	return 0
}

func resolvePermittedGateAction(pass *agentpass.AgentPass, toolName, action string) (string, bool) {
	toolAction := fmt.Sprintf("tool:exec:%s", toolName)
	if action != "" {
		toolAction = fmt.Sprintf("tool:exec:%s:%s", toolName, action)
	}
	if ok, _ := pass.Permits(toolAction); ok {
		return toolAction, true
	}
	generic := fmt.Sprintf("tool:exec:%s", toolName)
	if ok, _ := pass.Permits(generic); ok {
		return generic, true
	}
	if ok, _ := pass.Permits(action); ok {
		return action, true
	}
	return "", false
}

func executeGateAndReport(ctx context.Context, opts *gateExecOptions, brokerPubKey *mldsa.PublicKey, workflowManifest *attenuation.WorkflowManifest, now time.Time, stdout, stderr io.Writer) int {
	var execImpl gateway.ToolExecutor
	if opts.dryRun {
		execImpl = &dryRunToolExecutor{}
	} else {
		execImpl = gateway.NewSafeLocalExecutor(map[string]string{
			"echo": "/bin/echo",
			"git":  "/usr/bin/git",
		}, 10*time.Second)
	}

	gw, err := gateway.NewGateway(gateway.GatewayConfig{
		BrokerPubKey:     brokerPubKey,
		Executor:         execImpl,
		RevocationStore:  token.DefaultRevocationStore,
		WorkflowManifest: workflowManifest,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error initializing gateway: %v\n", err)
		return ux.ExitGeneralErr
	}

	var parsedTok *token.TaskToken
	rawTokStr := extractTokenString(opts.token, "access_token")
	if rawTokStr != "" {
		if pt, pErr := token.ParseAndVerifyToken(rawTokStr, brokerPubKey, now.UTC()); pErr == nil {
			if sErr := enforceTokenSessionIsolation(pt); sErr != nil {
				return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Gateway Rejection: %v", sErr), "conjoiner token issue --scope <scopes>", "Tokens bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", opts.asJSON, opts.showWhy)
			}
			parsedTok = pt
		}
	}

	resp, err := gw.Execute(ctx, gateway.ToolInvocationRequest{
		Token:            rawTokStr,
		DPoPProof:        opts.dpop,
		ToolName:         opts.tool,
		Action:           opts.action,
		Resource:         opts.resource,
		Arguments:        opts.remainingArgs,
		WorkflowManifest: workflowManifest,
	})
	if err != nil {
		if aErr := appendGateAuditLog(opts.auditLog, map[string]any{
			"status":  "denied",
			"dry_run": opts.dryRun,
			"tool":    opts.tool,
			"action":  opts.action,
			"error":   err.Error(),
		}); aErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error writing --audit-log: %v\n", aErr)
			return ux.ExitGeneralErr
		}
		return renderPolicyDeny(stderr, "CONJOINER_GATEWAY_REJECTED", fmt.Sprintf("Gateway Rejection: %v", err), "conjoiner explain scope --why", "Execution blocked by deterministic DPoP, scope, revocation, or path confinement policy.", "scope", opts.asJSON, opts.showWhy)
	}

	if opts.dryRun {
		dryPayload := map[string]any{
			"status":                    "dry_run",
			"dry_run":                   true,
			"allowed":                   true,
			"execution_id":              resp.ExecutionID,
			"tool":                      opts.tool,
			"action":                    opts.action,
			"resource":                  opts.resource,
			"require_hardware_presence": opts.requireHardware,
		}
		if parsedTok != nil {
			dryPayload["subject"] = parsedTok.Subject
			dryPayload["scope"] = parsedTok.Scope
		}
		if aErr := appendGateAuditLog(opts.auditLog, dryPayload); aErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error writing --audit-log: %v\n", aErr)
			return ux.ExitGeneralErr
		}
		enc, _ := json.MarshalIndent(dryPayload, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return ux.ExitOK
	}

	if aErr := appendGateAuditLog(opts.auditLog, map[string]any{
		"status":       "executed",
		"execution_id": resp.ExecutionID,
		"tool":         opts.tool,
		"action":       opts.action,
		"resource":     opts.resource,
	}); aErr != nil {
		_, _ = fmt.Fprintf(stderr, "Error writing --audit-log: %v\n", aErr)
		return ux.ExitGeneralErr
	}
	enc, _ := json.MarshalIndent(resp, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(enc))
	return ux.ExitOK
}

func appendGateAuditLog(path string, entry map[string]any) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	cleaned := filepath.Clean(trimmed)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("failed stating audit-log directory %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("refusing symlinked or non-directory audit-log directory %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("failed confining audit-log directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()
	if lfi, lErr := root.Lstat(base); lErr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return fmt.Errorf("refusing symlinked or non-regular audit-log file %s", cleaned)
		}
	}
	entry["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	f, err := root.OpenFile(base, os.O_CREATE|os.O_APPEND|os.O_WRONLY|openNoFollowFlag, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

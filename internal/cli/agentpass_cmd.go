package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/agentpass"
	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

func runAgentPassCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const apUsage = `Usage: conjoiner agentpass <issue|attenuate|verify|mint-token|exec> [flags]

Subcommands:
  issue       --scope <scopes> [--supervisor <name>] [--ttl 1h] [--json]
  attenuate   --parent <jwt|json|-> --requested-scope <scopes> [--ttl 30m] [--json]
  verify      --pass <jwt|json|->
  mint-token  --pass <jwt|json|-> --action <tool:action> [--dry-run] [-q|--raw]
  exec        Execute a tool under an AgentPass (alias for gate exec)

Run ` + "`conjoiner agentpass <subcommand> --help`" + ` for detailed flags.`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_SUBCOMMAND", "agentpass subcommand is required (issue, attenuate, verify, mint-token, exec)", "conjoiner agentpass --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, apUsage)
		return ux.ExitOK
	}

	now := time.Now()
	switch args[0] {
	case "exec":
		return runGateCommand(ctx, append([]string{"exec"}, args[1:]...), stdin, stdout, stderr)
	case "issue":
		return runAgentPassIssue(args, now, stdout, stderr)
	case "attenuate":
		return runAgentPassAttenuate(args, now, stdin, stdout, stderr)
	case "verify":
		return runAgentPassVerify(args[1:], now, stdin, stdout, stderr)
	case "mint-token":
		return runAgentPassMintToken(ctx, args, now, stdin, stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown agentpass subcommand %q", args[0]), "conjoiner agentpass --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func runAgentPassIssue(fullArgs []string, now time.Time, stdout, stderr io.Writer) int {
	issueCmd := flag.NewFlagSet("agentpass issue", flag.ContinueOnError)
	supFlag := issueCmd.String("supervisor", "", "Accountable human supervisor (e.g. user@org.dev or $USER)")
	agentFlag := issueCmd.String("agent", "", "Agent identifier (default: generated)")
	scopeFlag := issueCmd.String("scope", "", "Granted scope capabilities (comma-separated)")
	ttlFlag := issueCmd.Duration("ttl", 1*time.Hour, "AgentPass lifetime (default: 1h)")
	tokenTTLFlag := issueCmd.Duration("token-ttl", 30*time.Second, "Minted tool token TTL (default: 30s)")
	worktreeFlag := issueCmd.String("worktree", "", "Bound workspace worktree directory")
	dpopFlag := issueCmd.String("dpop-thumbprint", "", "Bound RFC 7638 DPoP key thumbprint (generated if empty)")
	hardwareFlag := issueCmd.Bool("require-hardware", false, "Require Locksmith hardware/biometric presence")
	jsonFlag := issueCmd.Bool("json", defaultJSONOutput(), "Output full JSON envelope including dpop_key")
	showWhy := issueCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(issueCmd, fullArgs[1:], stdout, stderr, "Usage: conjoiner agentpass issue --scope <scopes> [--supervisor <name>] [--ttl 1h] [--json]", "CONJOINER_AGENTPASS_ISSUE_FLAGS", "conjoiner agentpass issue --scope fs:read:./src"); !ok {
		return code
	}
	if issueCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_ISSUE_ARGS", fmt.Sprintf("unexpected argument %q", issueCmd.Arg(0)), "conjoiner agentpass issue --scope <scopes>", *jsonFlag, *showWhy)
	}
	if *scopeFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MISSING_SCOPE", "--scope is required", "conjoiner agentpass issue --scope fs:read:./src", *jsonFlag, *showWhy)
	}
	supervisor := *supFlag
	if supervisor == "" {
		supervisor = os.Getenv("USER")
		if supervisor == "" {
			supervisor = "local-developer"
		}
	}

	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(fullArgs, stderr, envErr)
	}
	if epvpActive {
		if ttlErr := epvpPol.CheckTokenTTL(*tokenTTLFlag); ttlErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "Requested token TTL exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *jsonFlag, *showWhy)
		}
	}

	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error acquiring broker keys: %v\n", err)
		return ux.ExitGeneralErr
	}
	dpopThumb, dpopKey, err := resolveOrGenerateDPoPThumbprint(*dpopFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error generating DPoP key: %v\n", err)
		return ux.ExitGeneralErr
	}

	opts := agentpass.IssueOptions{
		AgentID:         *agentFlag,
		HumanSupervisor: supervisor,
		SessionID:       resolveActiveSessionID(),
		Scope:           splitScopes(*scopeFlag),
		WorktreePath:    *worktreeFlag,
		DPoPThumbprint:  dpopThumb,
		RequireHardware: *hardwareFlag,
		Lifetime:        *ttlFlag,
		TokenTTL:        *tokenTTLFlag,
	}
	if epvpActive && epvpPol.MaxDelegationDepth > 0 {
		opts.MaxDepth = epvpPol.MaxDelegationDepth
	}

	pass, signed, err := agentpass.IssueRootPass(opts, keys.PrivateKey, now)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error issuing AgentPass: %v\n", err)
		return ux.ExitGeneralErr
	}

	if *jsonFlag || dpopKey != nil {
		output := map[string]any{
			"agentpass_token": signed,
			"pass_id":         pass.PassID,
			"agent_id":        pass.AgentID,
			"supervisor":      pass.HumanSupervisor,
			"scope":           pass.Scope,
			"expires_at":      pass.ExpiresAt,
			"expires_in":      pass.ExpiresAt - now.Unix(),
			"dpop_jkt":        pass.DPoPThumbprint,
		}
		if dpopKey != nil {
			output["dpop_key"] = dpopKeyJSON(dpopKey)
		}
		enc, _ := json.MarshalIndent(output, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
	} else {
		_, _ = fmt.Fprintln(stdout, signed)
	}
	return ux.ExitOK
}

func runAgentPassAttenuate(fullArgs []string, now time.Time, stdin io.Reader, stdout, stderr io.Writer) int {
	attenuateCmd := flag.NewFlagSet("agentpass attenuate", flag.ContinueOnError)
	parentFlag := attenuateCmd.String("parent", "", "Parent AgentPass JWT, JSON, or '-' for stdin")
	reqScopeFlag := attenuateCmd.String("requested-scope", "", "Attenuated subset scopes (comma-separated)")
	childAgentFlag := attenuateCmd.String("child-agent", "", "Child subagent ID (default: generated)")
	dpopFlag := attenuateCmd.String("dpop-thumbprint", "", "Child DPoP thumbprint")
	ttlFlag := attenuateCmd.Duration("ttl", 30*time.Minute, "Child pass lifetime")
	jsonFlag := attenuateCmd.Bool("json", defaultJSONOutput(), "Output detailed JSON metadata")
	showWhy := attenuateCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(attenuateCmd, fullArgs[1:], stdout, stderr, "Usage: conjoiner agentpass attenuate --parent <jwt|json|-> --requested-scope <scopes> [--ttl 30m] [--json]", "CONJOINER_AGENTPASS_ATTENUATE_FLAGS", "conjoiner agentpass attenuate --parent <jwt> --requested-scope <scopes>"); !ok {
		return code
	}
	if attenuateCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_ATTENUATE_ARGS", fmt.Sprintf("unexpected argument %q", attenuateCmd.Arg(0)), "conjoiner agentpass attenuate --parent <jwt> --requested-scope <scopes>", *jsonFlag, *showWhy)
	}
	if *parentFlag == "" || *reqScopeFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_ATTENUATE_MISSING_ARGS", "--parent and --requested-scope are required", "conjoiner agentpass attenuate --parent <jwt> --requested-scope <scopes>", *jsonFlag, *showWhy)
	}

	parentVal, pErr := resolveValueOrStdin(*parentFlag, stdin, "--parent")
	if pErr != nil {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_ATTENUATE_MISSING_ARGS", pErr.Error(), "conjoiner agentpass attenuate --parent <jwt> --requested-scope <scopes>", *jsonFlag, *showWhy)
	}
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(fullArgs, stderr, envErr)
	}
	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error acquiring broker keys: %v\n", err)
		return ux.ExitGeneralErr
	}

	parentPass, err := agentpass.Verify(extractTokenString(parentVal, "agentpass_token"), keys.PublicKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_INVALID", fmt.Sprintf("Error verifying parent AgentPass: %v", err), "conjoiner agentpass issue --scope <scopes>", "Parent AgentPass signature or expiry verification failed.", "dpop", *jsonFlag, *showWhy)
	}
	if sErr := enforceSessionIsolation(parentPass.SessionID); sErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "Parent AgentPass bound to another session cannot be attenuated across CONJOINER_SESSION_ID boundaries.", "dpop", *jsonFlag, *showWhy)
	}
	if epvpActive {
		if dErr := epvpPol.CheckDelegationDepth(parentPass.DelegationDepth); dErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_DEPTH_DENIED", dErr.Error(), "conjoiner policy validate --stdin", "Parent AgentPass delegation depth reached BONJOSKI_POLICY_CONJOINER max_delegation_depth.", "scope", *jsonFlag, *showWhy)
		}
	}

	dpopThumb, dpopKey, err := resolveOrGenerateDPoPThumbprint(*dpopFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error generating child DPoP key: %v\n", err)
		return ux.ExitGeneralErr
	}

	parentForAtten := *parentPass
	if epvpActive && epvpPol.MaxDelegationDepth > 0 && parentForAtten.MaxDepth > epvpPol.MaxDelegationDepth {
		parentForAtten.MaxDepth = epvpPol.MaxDelegationDepth
	}
	childPass, childSigned, err := agentpass.AttenuatePass(&parentForAtten, agentpass.AttenuateOptions{
		RequestedScope: splitScopes(*reqScopeFlag),
		ChildAgentID:   *childAgentFlag,
		ChildDPoPThumb: dpopThumb,
		Lifetime:       *ttlFlag,
	}, keys.PrivateKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_ATTENUATE_DENIED", fmt.Sprintf("Error attenuating AgentPass: %v", err), "conjoiner explain scope --why", "Child scopes must be a strict subset of the parent AgentPass scopes.", "scope", *jsonFlag, *showWhy)
	}

	if *jsonFlag || dpopKey != nil {
		output := map[string]any{
			"agentpass_token":  childSigned,
			"pass_id":          childPass.PassID,
			"parent_pass_id":   childPass.ParentPassID,
			"delegation_depth": childPass.DelegationDepth,
			"agent_id":         childPass.AgentID,
			"supervisor":       childPass.HumanSupervisor,
			"scope":            childPass.Scope,
			"expires_at":       childPass.ExpiresAt,
			"dpop_jkt":         childPass.DPoPThumbprint,
		}
		if dpopKey != nil {
			output["dpop_key"] = dpopKeyJSON(dpopKey)
		}
		enc, _ := json.MarshalIndent(output, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
	} else {
		_, _ = fmt.Fprintln(stdout, childSigned)
	}
	return ux.ExitOK
}

func runAgentPassVerify(args []string, now time.Time, stdin io.Reader, stdout, stderr io.Writer) int {
	verifyCmd := flag.NewFlagSet("agentpass verify", flag.ContinueOnError)
	passFlag := verifyCmd.String("pass", "", "AgentPass JWT string, JSON, or '-' for stdin")
	asJSON := verifyCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := verifyCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(verifyCmd, args, stdout, stderr, "Usage: conjoiner agentpass verify --pass <jwt|json|->", "CONJOINER_AGENTPASS_VERIFY_FLAGS", "conjoiner agentpass verify --pass <jwt>"); !ok {
		return code
	}
	if verifyCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_VERIFY_ARGS", fmt.Sprintf("unexpected argument %q", verifyCmd.Arg(0)), "conjoiner agentpass verify --pass <jwt>", *asJSON, *showWhy)
	}
	if *passFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MISSING_PASS", "--pass is required", "conjoiner agentpass verify --pass <jwt>", *asJSON, *showWhy)
	}

	passVal, pErr := resolveValueOrStdin(*passFlag, stdin, "--pass")
	if pErr != nil {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MISSING_PASS", pErr.Error(), "conjoiner agentpass verify --pass <jwt>", *asJSON, *showWhy)
	}
	pubKey, err := resolveBrokerPublicKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error acquiring broker public key: %v\n", err)
		return ux.ExitGeneralErr
	}

	pass, err := agentpass.Verify(extractTokenString(passVal, "agentpass_token"), pubKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_VERIFY_FAILED", fmt.Sprintf("Verification failed: %v", err), "conjoiner agentpass issue --scope <scopes>", "AgentPass failed cryptographic signature or expiration checks.", "dpop", *asJSON, *showWhy)
	}
	if sErr := enforceSessionIsolation(pass.SessionID); sErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "AgentPass bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
	}

	enc, _ := json.MarshalIndent(pass, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(enc))
	return ux.ExitOK
}

func runAgentPassMintToken(ctx context.Context, fullArgs []string, now time.Time, stdin io.Reader, stdout, stderr io.Writer) int {
	mintCmd := flag.NewFlagSet("agentpass mint-token", flag.ContinueOnError)
	passFlag := mintCmd.String("pass", "", "AgentPass JWT string, JSON, or '-' for stdin")
	actionFlag := mintCmd.String("action", "", "Tool action scope (e.g. 'git:commit', 'tool:exec:cat')")
	dryRunFlag := mintCmd.Bool("dry-run", false, "Check AgentPass scope and hardware gate without minting a token")
	rawFlag := mintCmd.Bool("raw", false, "Print bare signed task token string only")
	mintCmd.BoolVar(rawFlag, "q", false, "Alias for --raw")
	asJSON := mintCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON output/errors")
	showWhy := mintCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(mintCmd, fullArgs[1:], stdout, stderr, "Usage: conjoiner agentpass mint-token --pass <jwt|json|-> --action <tool:action> [--dry-run] [-q|--raw]", "CONJOINER_AGENTPASS_MINT_FLAGS", "conjoiner agentpass mint-token --pass <jwt> --action <tool:action>"); !ok {
		return code
	}
	if mintCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MINT_ARGS", fmt.Sprintf("unexpected argument %q", mintCmd.Arg(0)), "conjoiner agentpass mint-token --pass <jwt> --action <tool:action>", *asJSON, *showWhy)
	}
	if *passFlag == "" || *actionFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MINT_MISSING_ARGS", "--pass and --action are required", "conjoiner agentpass mint-token --pass <jwt> --action <tool:action>", *asJSON, *showWhy)
	}

	passVal, pErr := resolveValueOrStdin(*passFlag, stdin, "--pass")
	if pErr != nil {
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MINT_MISSING_ARGS", pErr.Error(), "conjoiner agentpass mint-token --pass <jwt> --action <tool:action>", *asJSON, *showWhy)
	}
	pubKey, err := resolveBrokerPublicKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error acquiring broker public key: %v\n", err)
		return ux.ExitGeneralErr
	}
	pass, err := agentpass.Verify(extractTokenString(passVal, "agentpass_token"), pubKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_INVALID", fmt.Sprintf("Error verifying AgentPass: %v", err), "conjoiner agentpass issue --scope <scopes>", "AgentPass failed cryptographic verification.", "dpop", *asJSON, *showWhy)
	}
	if sErr := enforceSessionIsolation(pass.SessionID); sErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "AgentPass bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
	}
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(fullArgs, stderr, envErr)
	}
	if epvpActive {
		if ttlErr := epvpPol.CheckTokenTTL(effectivePassToolTTL(pass)); ttlErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "AgentPass token_ttl exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *asJSON, *showWhy)
		}
	}

	permitted, err := pass.Permits(*actionFlag)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SCOPE_EVAL_ERROR", fmt.Sprintf("Error evaluating tool action: %v", err), "conjoiner explain scope --why", "Action scope could not be validated against AgentPass.", "scope", *asJSON, *showWhy)
	}
	if !permitted {
		return renderPolicyDeny(stderr, "CONJOINER_SCOPE_DENIED", fmt.Sprintf("action '%s' is not permitted under AgentPass scope [%s]", *actionFlag, strings.Join(pass.Scope, ", ")), "conjoiner explain scope --why", "Requested action is outside the AgentPass granted scopes.", "scope", *asJSON, *showWhy)
	}
	if hwErr := agentpass.NewHardwareGate().CheckAndAuthorize(ctx, pass, *actionFlag); hwErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_HARDWARE_GATE_DENIED", fmt.Sprintf("Hardware gate authorization failed: %v", hwErr), "conjoiner explain dpop --why", "Hardware presence authorization was denied.", "dpop", *asJSON, *showWhy)
	}
	if *dryRunFlag {
		enc, _ := json.MarshalIndent(map[string]any{
			"status":    "dry_run",
			"dry_run":   true,
			"permitted": true,
			"action":    *actionFlag,
			"pass_id":   pass.PassID,
			"agent_id":  pass.AgentID,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return ux.ExitOK
	}

	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error acquiring broker keys: %v\n", err)
		return ux.ExitGeneralErr
	}
	tok, signedTok, err := agentpass.MintToolToken(pass, *actionFlag, keys.PrivateKey, now)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_MINT_TOKEN_DENIED", fmt.Sprintf("Error minting tool token: %v", err), "conjoiner explain scope --why", "Failed minting attenuated tool token.", "scope", *asJSON, *showWhy)
	}
	if *rawFlag {
		_, _ = fmt.Fprintln(stdout, signedTok)
		return ux.ExitOK
	}
	enc, _ := json.MarshalIndent(map[string]any{
		"task_token": signedTok,
		"jti":        tok.JTI,
		"sub":        tok.Subject,
		"scope":      tok.Scope,
		"expires_in": tok.ExpiresAt - now.Unix(),
		"cnf":        tok.CNF,
	}, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(enc))
	return ux.ExitOK
}

func resolveOrGenerateDPoPThumbprint(dpopFlag string) (string, *token.DPoPKey, error) {
	if dpopFlag != "" {
		return dpopFlag, nil, nil
	}
	key, err := token.GenerateDPoPKey()
	if err != nil {
		return "", nil, err
	}
	return key.Thumbprint(), key, nil
}

func dpopKeyJSON(k *token.DPoPKey) map[string]string {
	return map[string]string{
		"thumbprint": k.Thumbprint(),
		"alg":        k.JWK().Alg,
		"jwk_pub":    k.JWK().Pub,
		"priv":       base64.RawURLEncoding.EncodeToString(k.PrivateKey.Bytes()),
	}
}

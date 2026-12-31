package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

func runTokenCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const tokenUsage = `Usage: conjoiner token <issue|attenuate|verify|revoke> [flags]

Subcommands:
  issue      --scope <scopes> [--ttl 30s] [--sub agent-root]
  attenuate  --parent <jwt|json|-> --requested-scope <scopes> [--parent-dpop <jwt>] [--ttl 30s]
  verify     --token <jwt|json|->
  revoke     --jti <id> [--reason <reason>] [--ttl 24h] [--all-sessions]

Run ` + "`conjoiner token <subcommand> --help`" + ` for detailed flags.`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_SUBCOMMAND", "token subcommand is required (issue, attenuate, verify, revoke)", "conjoiner token --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, tokenUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "issue":
		return runTokenIssue(ctx, args, stdout, stderr)
	case "attenuate":
		return runTokenAttenuate(ctx, args, stdin, stdout, stderr)
	case "verify":
		return runTokenVerify(args[1:], stdin, stdout, stderr)
	case "revoke":
		return runTokenRevoke(args[1:], stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_TOKEN_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown token subcommand %q", args[0]), "conjoiner token --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func runTokenIssue(ctx context.Context, fullArgs []string, stdout, stderr io.Writer) int {
	issueCmd := flag.NewFlagSet("token issue", flag.ContinueOnError)
	scopeFlag := issueCmd.String("scope", "", "Comma-separated or space-separated scope capabilities")
	ttlFlag := issueCmd.Duration("ttl", 30*time.Second, "Token TTL (default: 30s)")
	subFlag := issueCmd.String("sub", "agent-root", "Subject / Agent ID")
	asJSON := issueCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := issueCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(issueCmd, fullArgs[1:], stdout, stderr, "Usage: conjoiner token issue --scope <scopes> [--ttl 30s] [--sub agent-root]", "CONJOINER_TOKEN_ISSUE_FLAGS", "conjoiner token issue --scope fs:read:./src"); !ok {
		return code
	}
	if issueCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_ISSUE_ARGS", fmt.Sprintf("unexpected argument %q", issueCmd.Arg(0)), "conjoiner token issue --scope <scopes>", *asJSON, *showWhy)
	}
	if *scopeFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_MISSING_SCOPE", "--scope is required", "conjoiner token issue --scope fs:read:./src", *asJSON, *showWhy)
	}
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(fullArgs, stderr, envErr)
	}
	if epvpActive {
		if ttlErr := epvpPol.CheckTokenTTL(*ttlFlag); ttlErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "Requested token TTL exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *asJSON, *showWhy)
		}
	}

	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return ux.ExitGeneralErr
	}
	broker, err := token.NewTokenBroker(token.BrokerConfig{
		PrivateKey: keys.PrivateKey,
		PublicKey:  keys.PublicKey,
		DefaultTTL: *ttlFlag,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return ux.ExitGeneralErr
	}
	dpopKey, err := token.GenerateDPoPKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error generating DPoP key: %v\n", err)
		return ux.ExitGeneralErr
	}

	tok, signedToken, err := broker.IssueRootToken(ctx, token.RootTokenRequest{
		Subject:        *subFlag,
		SessionID:      resolveActiveSessionID(),
		Scopes:         splitScopes(*scopeFlag),
		TTL:            *ttlFlag,
		DPoPThumbprint: dpopKey.Thumbprint(),
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error issuing token: %v\n", err)
		return ux.ExitGeneralErr
	}

	output := map[string]any{
		"access_token": signedToken,
		"token_type":   "DPoP",
		"expires_in":   tok.ExpiresAt - tok.IssuedAt,
		"scope":        tok.Scope,
		"cnf":          tok.CNF,
		"dpop_key": map[string]string{
			"thumbprint": dpopKey.Thumbprint(),
			"alg":        dpopKey.JWK().Alg,
			"jwk_pub":    dpopKey.JWK().Pub,
			"priv":       base64.RawURLEncoding.EncodeToString(dpopKey.PrivateKey.Bytes()),
		},
	}
	enc, _ := json.MarshalIndent(output, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(enc))
	return ux.ExitOK
}

func runTokenAttenuate(ctx context.Context, fullArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	attenuateCmd := flag.NewFlagSet("token attenuate", flag.ContinueOnError)
	parentFlag := attenuateCmd.String("parent", "", "Parent token JWT or JSON object containing access_token")
	parentDPoPFlag := attenuateCmd.String("parent-dpop", "", "Parent DPoP proof JWT (optional if --parent JSON includes dpop_key.priv)")
	reqScopeFlag := attenuateCmd.String("requested-scope", "", "Requested attenuated scopes (must be subset)")
	ttlFlag := attenuateCmd.Duration("ttl", 30*time.Second, "Child token TTL")
	asJSON := attenuateCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := attenuateCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(attenuateCmd, fullArgs[1:], stdout, stderr, "Usage: conjoiner token attenuate --parent <jwt|json> --requested-scope <scopes> [--parent-dpop <jwt>] [--ttl 30s]", "CONJOINER_TOKEN_ATTENUATE_FLAGS", "conjoiner token attenuate --parent \"$TOKEN_JSON\" --requested-scope fs:read:./src"); !ok {
		return code
	}
	if attenuateCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_ATTENUATE_ARGS", fmt.Sprintf("unexpected argument %q", attenuateCmd.Arg(0)), "conjoiner token attenuate --parent <jwt> --requested-scope <scopes>", *asJSON, *showWhy)
	}
	if *parentFlag == "" || *reqScopeFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_ATTENUATE_MISSING_ARGS", "--parent and --requested-scope are required", "conjoiner token attenuate --parent \"$TOKEN_JSON\" --requested-scope fs:read:./src", *asJSON, *showWhy)
	}

	parentVal, pErr := resolveValueOrStdin(*parentFlag, stdin, "--parent")
	if pErr != nil {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_ATTENUATE_MISSING_ARGS", pErr.Error(), "conjoiner token attenuate --parent \"$TOKEN_JSON\" --requested-scope fs:read:./src", *asJSON, *showWhy)
	}
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(fullArgs, stderr, envErr)
	}
	if epvpActive {
		if ttlErr := epvpPol.CheckTokenTTL(*ttlFlag); ttlErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "Requested token TTL exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *asJSON, *showWhy)
		}
	}

	exchangeURI := token.DefaultExchangeURI
	parentJWT, parentProof := parseParentTokenAndProof(parentVal, *parentDPoPFlag, exchangeURI)

	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return ux.ExitGeneralErr
	}
	if code := checkParentTokenPolicy(parentJWT, keys, epvpPol, epvpActive, stderr, *asJSON, *showWhy); code != 0 {
		return code
	}

	return executeTokenExchange(ctx, keys, exchangeURI, parentJWT, parentProof, *reqScopeFlag, *ttlFlag, stdout, stderr, *asJSON, *showWhy)
}

func parseParentTokenAndProof(parentVal, parentProof, exchangeURI string) (string, string) {
	parentJWT := parentVal
	if !strings.HasPrefix(strings.TrimSpace(parentJWT), "{") {
		return parentJWT, parentProof
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(parentJWT), &parsed); err != nil {
		return parentJWT, parentProof
	}
	if tok, ok := parsed["access_token"].(string); ok {
		parentJWT = tok
	}
	if parentProof != "" {
		return parentJWT, parentProof
	}
	dkMap, ok := parsed["dpop_key"].(map[string]any)
	if !ok {
		return parentJWT, parentProof
	}
	privB64, ok := dkMap["priv"].(string)
	if !ok || privB64 == "" {
		return parentJWT, parentProof
	}
	seedBytes, decErr := base64.RawURLEncoding.DecodeString(privB64)
	if decErr != nil {
		return parentJWT, parentProof
	}
	defer clear(seedBytes)
	if parentKey, keyErr := token.NewDPoPKeyFromSeed(seedBytes); keyErr == nil {
		if p, pErr := parentKey.CreateProof("POST", exchangeURI, parentJWT); pErr == nil {
			parentProof = p
		}
		parentKey.Zeroize()
	}
	return parentJWT, parentProof
}

func checkParentTokenPolicy(parentJWT string, keys *RootKeyStorage, epvpPol epvp.Policy, epvpActive bool, stderr io.Writer, asJSON, showWhy bool) int {
	parentTok, ptErr := token.ParseAndVerifyToken(parentJWT, keys.PublicKey, time.Now().UTC())
	if ptErr != nil {
		return 0
	}
	if sErr := enforceSessionIsolation(parentTok.SessionID); sErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner token issue --scope <scopes>", "Parent token bound to another session cannot be attenuated across CONJOINER_SESSION_ID boundaries.", "dpop", asJSON, showWhy)
	}
	if epvpActive {
		if dErr := epvpPol.CheckDelegationDepth(parentTok.Depth); dErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_POLICY_DEPTH_DENIED", dErr.Error(), "conjoiner policy validate --stdin", "Parent token depth reached BONJOSKI_POLICY_CONJOINER max_delegation_depth.", "scope", asJSON, showWhy)
		}
	}
	return 0
}

func executeTokenExchange(ctx context.Context, keys *RootKeyStorage, exchangeURI, parentJWT, parentProof, reqScope string, ttl time.Duration, stdout, stderr io.Writer, asJSON, showWhy bool) int {
	broker, err := token.NewTokenBroker(token.BrokerConfig{
		PrivateKey:  keys.PrivateKey,
		PublicKey:   keys.PublicKey,
		ExchangeURI: exchangeURI,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return ux.ExitGeneralErr
	}
	childDPoP, err := token.GenerateDPoPKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error generating child DPoP key: %v\n", err)
		return ux.ExitGeneralErr
	}
	defer childDPoP.Zeroize()
	childProof, err := childDPoP.CreateProof("POST", exchangeURI, "")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error generating DPoP proof: %v\n", err)
		return ux.ExitGeneralErr
	}

	resp, childTok, err := broker.ExchangeToken(ctx, token.TokenExchangeRequest{
		GrantType:        token.GrantTypeTokenExchange,
		SubjectToken:     parentJWT,
		SubjectTokenType: token.TokenTypeAccessToken,
		Scope:            splitScopes(reqScope),
		TTL:              ttl,
		DPoPProof:        childProof,
		ParentDPoPProof:  parentProof,
		ExchangeURI:      exchangeURI,
	})
	if err != nil {
		if errors.Is(err, attenuation.ErrSupersetScopeDenied) {
			return renderPolicyDeny(stderr, "CONJOINER_SCOPE_ESCALATION_DENIED", fmt.Sprintf("requested scope violates attenuation invariant (not a strict subset): %v", err), "conjoiner explain scope --why", "Child scopes must be a strict subset of parent scopes (ChildScope = ParentScope ∩ RequestedScope).", "scope", asJSON, showWhy)
		}
		return renderPolicyDeny(stderr, "CONJOINER_TOKEN_EXCHANGE_DENIED", fmt.Sprintf("token exchange failed: %v", err), "conjoiner explain dpop --why", "Token exchange requires a valid, unexpired, DPoP-bound parent token.", "dpop", asJSON, showWhy)
	}

	out := map[string]any{
		"access_token": resp.AccessToken,
		"token_type":   resp.TokenType,
		"expires_in":   resp.ExpiresIn,
		"scope":        childTok.Scope,
		"cnf":          childTok.CNF,
		"parent_jti":   childTok.ParentTokenID,
		"depth":        childTok.Depth,
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(enc))
	return ux.ExitOK
}

func runTokenVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	verifyCmd := flag.NewFlagSet("token verify", flag.ContinueOnError)
	tokFlag := verifyCmd.String("token", "", "Token JWT string or '-' for stdin")
	asJSON := verifyCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON output/errors")
	showWhy := verifyCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(verifyCmd, args, stdout, stderr, "Usage: conjoiner token verify --token <jwt|-> [--json]", "CONJOINER_TOKEN_VERIFY_FLAGS", "conjoiner token verify --token <jwt>"); !ok {
		return code
	}
	if verifyCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_VERIFY_ARGS", fmt.Sprintf("unexpected argument %q", verifyCmd.Arg(0)), "conjoiner token verify --token <jwt>", *asJSON, *showWhy)
	}
	if *tokFlag == "" {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_MISSING_TOKEN", "--token is required", "conjoiner token verify --token <jwt>", *asJSON, *showWhy)
	}

	tokInput, tErr := resolveValueOrStdin(*tokFlag, stdin, "--token")
	if tErr != nil {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_MISSING_TOKEN", tErr.Error(), "conjoiner token verify --token <jwt>", *asJSON, *showWhy)
	}
	pubKey, err := resolveBrokerPublicKey()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return ux.ExitGeneralErr
	}
	tok, err := token.ParseAndVerifyToken(extractTokenString(tokInput, "access_token"), pubKey, time.Now().UTC())
	if err != nil {
		if errors.Is(err, token.ErrTokenRevoked) {
			return renderPolicyDeny(stderr, "CONJOINER_TOKEN_REVOKED", fmt.Sprintf("Token verification failed: %v", err), "conjoiner token issue --scope <scopes>", "Revoked tokens are rejected fail-closed.", "dpop", *asJSON, *showWhy)
		}
		return renderPolicyDeny(stderr, "CONJOINER_TOKEN_VERIFY_FAILED", fmt.Sprintf("Token verification failed: %v", err), "conjoiner token issue --scope <scopes>", "Tokens must carry a valid ML-DSA-87 broker signature and be unexpired and unrevoked.", "dpop", *asJSON, *showWhy)
	}
	if sErr := enforceTokenSessionIsolation(tok); sErr != nil {
		return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner token issue --scope <scopes>", "Tokens bound to another session cannot be presented across CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
	}
	if token.DefaultRevocationStore.IsRevoked(tok.JTI, tok.SessionID, tok.Subject) {
		return renderPolicyDeny(stderr, "CONJOINER_TOKEN_REVOKED", "Token has been revoked", "conjoiner token issue --scope <scopes>", "Revoked tokens are rejected fail-closed.", "dpop", *asJSON, *showWhy)
	}

	enc, _ := json.MarshalIndent(tok, "", "  ")
	if *asJSON {
		_, _ = fmt.Fprintln(stdout, string(enc))
	} else {
		_, _ = fmt.Fprintln(stdout, "Token is VALID:")
		_, _ = fmt.Fprintln(stdout, string(enc))
	}
	return ux.ExitOK
}

func runTokenRevoke(args []string, stdout, stderr io.Writer) int {
	revokeCmd := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	jtiFlag := revokeCmd.String("jti", "", "JTI of the token to revoke")
	reasonFlag := revokeCmd.String("reason", "manual CLI revocation", "Reason for token revocation")
	ttlFlag := revokeCmd.Duration("ttl", 24*time.Hour, "Revocation retention window (default: 24h)")
	allSessions := revokeCmd.Bool("all-sessions", false, "Apply revocation across all concurrent CONJOINER_SESSION_ID worktrees")
	asJSON := revokeCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := revokeCmd.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(revokeCmd, args, stdout, stderr, "Usage: conjoiner token revoke --jti <id> [--reason <reason>] [--ttl 24h] [--all-sessions]", "CONJOINER_TOKEN_REVOKE_FLAGS", "conjoiner token revoke --jti <id>"); !ok {
		return code
	}
	if revokeCmd.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_REVOKE_ARGS", fmt.Sprintf("unexpected argument %q", revokeCmd.Arg(0)), "conjoiner token revoke --jti <id>", *asJSON, *showWhy)
	}
	if strings.TrimSpace(*jtiFlag) == "" {
		return renderUsageErr(stderr, "CONJOINER_TOKEN_MISSING_JTI", "--jti is required", "conjoiner token revoke --jti <id>", *asJSON, *showWhy)
	}

	jti := strings.TrimSpace(*jtiFlag)
	expiresAt := time.Now().UTC().Add(*ttlFlag)
	scopedSession := resolveActiveSessionID()
	if *allSessions {
		scopedSession = ""
	}

	if err := token.DefaultRevocationStore.RevokeWithReason(jti, expiresAt, *reasonFlag); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error revoking token in memory: %v\n", err)
		return ux.ExitGeneralErr
	}
	if path := getRevocationsFilePath(); path != "" {
		if err := token.PersistScopedRevocationToFile(path, "jti:"+jti, scopedSession, expiresAt, *reasonFlag); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error persisting revocation to disk: %v\n", err)
			return ux.ExitGeneralErr
		}
	}

	output := map[string]any{
		"status":       "revoked",
		"jti":          jti,
		"reason":       *reasonFlag,
		"session_id":   scopedSession,
		"all_sessions": *allSessions,
		"expires_at":   expiresAt.Format(time.RFC3339),
	}
	enc, _ := json.MarshalIndent(output, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(enc))
	return ux.ExitOK
}

func runDPoPCommand(args []string, stdout, stderr io.Writer) int {
	const dpopUsage = `Usage: conjoiner dpop <keygen> [flags]

Subcommands:
  keygen  Generate an ephemeral FIPS 204 ML-DSA-87 DPoP keypair`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_DPOP_SUBCOMMAND", "dpop subcommand is required (keygen)", "conjoiner dpop --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, dpopUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("dpop keygen", flag.ContinueOnError)
		asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
		showWhy := fs.Bool("why", false, "Show deep explanation on error")
		if code, ok := parseConjoinerFlags(fs, args[1:], stdout, stderr, "Usage: conjoiner dpop keygen", "CONJOINER_DPOP_FLAGS", "conjoiner dpop keygen"); !ok {
			return code
		}
		if fs.NArg() > 0 {
			return renderUsageErr(stderr, "CONJOINER_DPOP_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "conjoiner dpop keygen", *asJSON, *showWhy)
		}
		key, err := token.GenerateDPoPKey()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
			return ux.ExitGeneralErr
		}
		out := map[string]string{
			"kty":        key.JWK().Kty,
			"alg":        key.JWK().Alg,
			"pub":        key.JWK().Pub,
			"thumbprint": key.Thumbprint(),
		}
		enc, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return ux.ExitOK
	default:
		return renderUsageErr(stderr, "CONJOINER_DPOP_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown dpop subcommand %q", args[0]), "conjoiner dpop --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

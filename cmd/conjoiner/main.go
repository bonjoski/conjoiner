//go:debug tlskex=no256ecc
//go:debug tlsdemote256ecc=0

package main

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/agentpass"
	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/epvp"
	"github.com/bonjoski/conjoiner/pkg/gateway"
	"github.com/bonjoski/conjoiner/pkg/mandate"
	"github.com/bonjoski/conjoiner/pkg/mcp"
	"github.com/bonjoski/conjoiner/pkg/mcp/guard"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
	"github.com/bonjoski/conjoiner/pkg/version"
)

// RootKeyStorage stores or simulates the local ML-DSA-87 broker signing key.
type RootKeyStorage struct {
	PrivateKey *mldsa.PrivateKey
	PublicKey  *mldsa.PublicKey
}

func loadOrCreateBrokerKeyFile(dir string) (*RootKeyStorage, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed creating broker key directory %s: %w", dir, err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("failed stating broker key directory %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory broker key path %s", dir)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("failed confining broker key directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	const keyName = "broker.mldsa87.key"

	readExisting := func() (*RootKeyStorage, error) {
		lfi, lerr := root.Lstat(keyName)
		if lerr != nil {
			return nil, lerr
		}
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing symlinked or non-regular broker key %s", filepath.Join(dir, keyName))
		}
		f, oerr := root.OpenFile(keyName, os.O_RDONLY|openNoFollowFlag, 0)
		if oerr != nil {
			return nil, fmt.Errorf("failed opening broker key %s: %w", filepath.Join(dir, keyName), oerr)
		}
		defer func() { _ = f.Close() }()

		fdInfo, serr := f.Stat()
		if serr != nil {
			return nil, fmt.Errorf("failed stating broker key fd: %w", serr)
		}
		if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
			return nil, fmt.Errorf("refusing broker key whose file identity changed during open")
		}
		if fdInfo.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("refusing broker key %s with insecure permissions %04o (expected 0600)", filepath.Join(dir, keyName), fdInfo.Mode().Perm())
		}

		data, rerr := io.ReadAll(io.LimitReader(f, token.MLDSA87SeedSize+1))
		if rerr != nil {
			return nil, fmt.Errorf("failed reading broker key: %w", rerr)
		}
		defer clear(data)
		if len(data) != token.MLDSA87SeedSize {
			return nil, fmt.Errorf("corrupt broker key %s: expected %d-byte ML-DSA-87 seed, got %d bytes", filepath.Join(dir, keyName), token.MLDSA87SeedSize, len(data))
		}
		priv, kerr := mldsa.NewPrivateKey(mldsa.MLDSA87(), data)
		if kerr != nil {
			return nil, fmt.Errorf("failed instantiating ML-DSA-87 broker key: %w", kerr)
		}
		return &RootKeyStorage{PrivateKey: priv, PublicKey: priv.PublicKey()}, nil
	}

	if ks, rerr := readExisting(); rerr == nil {
		return ks, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, rerr
	}

	// Atomically create a new 32-byte ML-DSA-87 seed via O_CREATE|O_EXCL|O_NOFOLLOW.
	// Write seed to a unique sibling temp file and hard-link/rename or write under O_EXCL so
	// N=8 concurrent cold starts never clobber each other or read a half-written seed.
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed generating ML-DSA-87 broker key: %w", err)
	}
	seed := priv.Bytes()
	defer clear(seed)

	tmpSuffix, err := token.GenerateRandomJTI()
	if err != nil {
		return nil, fmt.Errorf("failed generating temp broker key suffix: %w", err)
	}
	tmpName := ".broker.mldsa87.key." + tmpSuffix + ".tmp"
	tf, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|openNoFollowFlag, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed creating temp broker key file: %w", err)
	}
	if _, werr := tf.Write(seed); werr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("failed writing temp broker key seed: %w", werr)
	}
	if serr := tf.Sync(); serr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("failed syncing temp broker key seed: %w", serr)
	}
	if cerr := tf.Close(); cerr != nil {
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("failed closing temp broker key file: %w", cerr)
	}

	// Atomically publish only if broker.mldsa87.key still does not exist (hard link fails with EEXIST on race).
	if lerr := root.Link(tmpName, keyName); lerr != nil {
		_ = root.Remove(tmpName)
		if errors.Is(lerr, os.ErrExist) {
			return readExisting()
		}
		return nil, fmt.Errorf("failed publishing broker key %s: %w", filepath.Join(dir, keyName), lerr)
	}
	_ = root.Remove(tmpName)
	return &RootKeyStorage{PrivateKey: priv, PublicKey: priv.PublicKey()}, nil
}

func getOrGenerateBrokerKeys() (*RootKeyStorage, error) {
	// 1. Check environment variable (base64-encoded 32-byte ML-DSA-87 seed)
	privBase64 := os.Getenv("CONJOINER_ROOT_KEY")
	if privBase64 != "" {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privBase64))
		if err != nil {
			return nil, fmt.Errorf("failed decoding CONJOINER_ROOT_KEY: %w", err)
		}
		defer clear(seed)
		if len(seed) != token.MLDSA87SeedSize {
			return nil, fmt.Errorf("invalid CONJOINER_ROOT_KEY seed length %d (expected %d)", len(seed), token.MLDSA87SeedSize)
		}
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, fmt.Errorf("failed instantiating ML-DSA-87 key from CONJOINER_ROOT_KEY: %w", err)
		}
		return &RootKeyStorage{PrivateKey: priv, PublicKey: priv.PublicKey()}, nil
	}

	// 2. Load or atomically initialize ~/.conjoiner/broker.mldsa87.key (or CONJOINER_RUNTIME_DIR) fail-closed
	dir, err := resolveConjoinerRuntimeDir()
	if err != nil {
		return nil, err
	}
	return loadOrCreateBrokerKeyFile(dir)
}

type dryRunToolExecutor struct{}

func (d *dryRunToolExecutor) Execute(_ context.Context, _ gateway.ExecutionContext) (*gateway.ExecutionResult, error) {
	return &gateway.ExecutionResult{
		ExitCode: 0,
	}, nil
}

func resolveBrokerPublicKey() (*mldsa.PublicKey, error) {
	if pubSpec := strings.TrimSpace(os.Getenv("CONJOINER_BROKER_PUBKEY")); pubSpec != "" {
		decoded, err := base64.StdEncoding.DecodeString(pubSpec)
		if err != nil {
			decodedURL, uerr := base64.RawURLEncoding.DecodeString(pubSpec)
			if uerr != nil {
				return nil, fmt.Errorf("invalid base64 CONJOINER_BROKER_PUBKEY: %w", err)
			}
			decoded = decodedURL
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), decoded)
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-87 CONJOINER_BROKER_PUBKEY: %w", err)
		}
		return pub, nil
	}
	if privBase64 := strings.TrimSpace(os.Getenv("CONJOINER_ROOT_KEY")); privBase64 != "" {
		seed, err := base64.StdEncoding.DecodeString(privBase64)
		if err != nil {
			return nil, fmt.Errorf("failed decoding CONJOINER_ROOT_KEY: %w", err)
		}
		defer clear(seed)
		if len(seed) != token.MLDSA87SeedSize {
			return nil, fmt.Errorf("invalid CONJOINER_ROOT_KEY seed length %d (expected %d)", len(seed), token.MLDSA87SeedSize)
		}
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, fmt.Errorf("failed instantiating ML-DSA-87 key from CONJOINER_ROOT_KEY: %w", err)
		}
		return priv.PublicKey(), nil
	}
	dir, err := resolveConjoinerRuntimeDir()
	if err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("broker public key not initialized in %s (set CONJOINER_BROKER_PUBKEY or issue a token first)", dir)
		}
		return nil, fmt.Errorf("failed stating broker key directory %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory broker key path %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("failed confining broker key directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	const keyName = "broker.mldsa87.key"
	lfi, err := root.Lstat(keyName)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("broker public key not initialized at %s (set CONJOINER_BROKER_PUBKEY or issue a token first)", filepath.Join(dir, keyName))
		}
		return nil, fmt.Errorf("failed stating broker key %s: %w", filepath.Join(dir, keyName), err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlinked or non-regular broker key %s", filepath.Join(dir, keyName))
	}
	f, err := root.OpenFile(keyName, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		return nil, fmt.Errorf("failed opening broker key %s: %w", filepath.Join(dir, keyName), err)
	}
	defer func() { _ = f.Close() }()
	fdInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed stating broker key fd: %w", err)
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, fmt.Errorf("refusing broker key whose file identity changed during open")
	}
	if fdInfo.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("refusing broker key %s with insecure permissions %04o (expected 0600)", filepath.Join(dir, keyName), fdInfo.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, token.MLDSA87SeedSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed reading broker key: %w", err)
	}
	defer clear(data)
	if len(data) != token.MLDSA87SeedSize {
		return nil, fmt.Errorf("corrupt broker key %s: expected %d-byte ML-DSA-87 seed, got %d bytes", filepath.Join(dir, keyName), token.MLDSA87SeedSize, len(data))
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), data)
	if err != nil {
		return nil, fmt.Errorf("failed instantiating ML-DSA-87 broker key: %w", err)
	}
	return priv.PublicKey(), nil
}

func enforceSessionIsolation(claimSessionID string) error {
	activeSess := resolveActiveSessionID()
	if activeSess != "" && claimSessionID != "" && claimSessionID != activeSess {
		return fmt.Errorf("session %q does not match active CONJOINER_SESSION_ID %q", claimSessionID, activeSess)
	}
	return nil
}

func enforceTokenSessionIsolation(tok *token.TaskToken) error {
	if tok == nil {
		return errors.New("token is nil")
	}
	return enforceSessionIsolation(tok.SessionID)
}

func getRevocationsFilePath() string {
	if p := os.Getenv("CONJOINER_REVOCATIONS_FILE"); p != "" {
		return p
	}
	if dir, err := resolveConjoinerRuntimeDir(); err == nil && dir != "" {
		return filepath.Join(dir, "revocations.json")
	}
	return ""
}

func initRevocations() error {
	if path := getRevocationsFilePath(); path != "" {
		return token.LoadScopedRevocationsFromFile(token.DefaultRevocationStore, path, resolveActiveSessionID())
	}
	return nil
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

func effectivePassToolTTL(pass *agentpass.AgentPass) time.Duration {
	if pass == nil || pass.TokenTTL <= 0 {
		return agentpass.DefaultToolTokenTTL
	}
	return time.Duration(pass.TokenTTL) * time.Second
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

func main() {
	exeName := filepath.Base(os.Args[0])
	if exeName == "mcp-conjoiner-proxy" {
		if preCode := startupPolicyPreflight(append([]string{"mcp-proxy"}, os.Args[1:]...), os.Stderr); preCode != 0 {
			os.Exit(preCode)
		}
		if err := initRevocations(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "Error loading revocations store: %v\n", err)
			os.Exit(ux.ExitPolicyDeny)
		}
		os.Exit(runMCPShimCommand(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}

	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
		return runTokenCommand(rest, stdin, stdout, stderr)
	case "agentpass", "pass":
		return runAgentPassCommand(rest, stdin, stdout, stderr)
	case "dpop":
		return runDPoPCommand(rest, stdout, stderr)
	case "gate":
		return runGateCommand(rest, stdin, stdout, stderr)
	case "run", "exec":
		return runGateCommand(append([]string{"exec"}, rest...), stdin, stdout, stderr)
	case "mandate":
		return runMandateCommand(rest, stdout, stderr)
	case "ledger":
		return runLedgerCommand(rest, stdout, stderr)
	case "doctor":
		return runDoctorCommand(rest, stdout, stderr)
	case "completion":
		return runCompletionCommand(rest, stdout, stderr)
	case "mcp":
		return runMCPCommand(rest, stdin, stdout, stderr)
	case "mcp-shim", "mcp-proxy":
		return runMCPShimCommand(rest, stdin, stdout, stderr)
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

// Token CLI subcommands
func runTokenCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
		issueCmd := flag.NewFlagSet("token issue", flag.ContinueOnError)
		scopeFlag := issueCmd.String("scope", "", "Comma-separated or space-separated scope capabilities")
		ttlFlag := issueCmd.Duration("ttl", 30*time.Second, "Token TTL (default: 30s)")
		subFlag := issueCmd.String("sub", "agent-root", "Subject / Agent ID")
		asJSON := issueCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
		showWhy := issueCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(issueCmd, args[1:], stdout, stderr, "Usage: conjoiner token issue --scope <scopes> [--ttl 30s] [--sub agent-root]", "CONJOINER_TOKEN_ISSUE_FLAGS", "conjoiner token issue --scope fs:read:./src"); !ok {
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
			return renderInvalidPolicyError(args, stderr, envErr)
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

		scopes := splitScopes(*scopeFlag)
		ctx := context.Background()
		tok, signedToken, err := broker.IssueRootToken(ctx, token.RootTokenRequest{
			Subject:        *subFlag,
			SessionID:      resolveActiveSessionID(),
			Scopes:         scopes,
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

	case "attenuate":
		attenuateCmd := flag.NewFlagSet("token attenuate", flag.ContinueOnError)
		parentFlag := attenuateCmd.String("parent", "", "Parent token JWT or JSON object containing access_token")
		parentDPoPFlag := attenuateCmd.String("parent-dpop", "", "Parent DPoP proof JWT (optional if --parent JSON includes dpop_key.priv)")
		reqScopeFlag := attenuateCmd.String("requested-scope", "", "Requested attenuated scopes (must be subset)")
		ttlFlag := attenuateCmd.Duration("ttl", 30*time.Second, "Child token TTL")
		asJSON := attenuateCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
		showWhy := attenuateCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(attenuateCmd, args[1:], stdout, stderr, "Usage: conjoiner token attenuate --parent <jwt|json> --requested-scope <scopes> [--parent-dpop <jwt>] [--ttl 30s]", "CONJOINER_TOKEN_ATTENUATE_FLAGS", "conjoiner token attenuate --parent \"$TOKEN_JSON\" --requested-scope fs:read:./src"); !ok {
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
			return renderInvalidPolicyError(args, stderr, envErr)
		}
		if epvpActive {
			if ttlErr := epvpPol.CheckTokenTTL(*ttlFlag); ttlErr != nil {
				return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "Requested token TTL exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *asJSON, *showWhy)
			}
		}

		exchangeURI := token.DefaultExchangeURI

		// Extract parent token string (may be raw JWT or JSON object)
		parentJWT := parentVal
		parentProof := *parentDPoPFlag
		if strings.HasPrefix(strings.TrimSpace(parentJWT), "{") {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(parentJWT), &parsed); err == nil {
				if tok, ok := parsed["access_token"].(string); ok {
					parentJWT = tok
				}
				if parentProof == "" {
					if dkMap, ok := parsed["dpop_key"].(map[string]any); ok {
						if privB64, ok := dkMap["priv"].(string); ok && privB64 != "" {
							if seedBytes, decErr := base64.RawURLEncoding.DecodeString(privB64); decErr == nil {
								if parentKey, keyErr := token.NewDPoPKeyFromSeed(seedBytes); keyErr == nil {
									if p, pErr := parentKey.CreateProof("POST", exchangeURI, parentJWT); pErr == nil {
										parentProof = p
									}
									parentKey.Zeroize()
								}
								clear(seedBytes)
							}
						}
					}
				}
			}
		}

		keys, err := getOrGenerateBrokerKeys()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
			return ux.ExitGeneralErr
		}

		if parentTok, ptErr := token.ParseAndVerifyToken(parentJWT, keys.PublicKey, time.Now().UTC()); ptErr == nil {
			if sErr := enforceSessionIsolation(parentTok.SessionID); sErr != nil {
				return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner token issue --scope <scopes>", "Parent token bound to another session cannot be attenuated across CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
			}
			if epvpActive {
				if dErr := epvpPol.CheckDelegationDepth(parentTok.Depth); dErr != nil {
					return renderPolicyDeny(stderr, "CONJOINER_POLICY_DEPTH_DENIED", dErr.Error(), "conjoiner policy validate --stdin", "Parent token depth reached BONJOSKI_POLICY_CONJOINER max_delegation_depth.", "scope", *asJSON, *showWhy)
				}
			}
		}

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

		childProof, err := childDPoP.CreateProof("POST", exchangeURI, "")
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error generating DPoP proof: %v\n", err)
			return ux.ExitGeneralErr
		}

		ctx := context.Background()
		resp, childTok, err := broker.ExchangeToken(ctx, token.TokenExchangeRequest{
			GrantType:        token.GrantTypeTokenExchange,
			SubjectToken:     parentJWT,
			SubjectTokenType: token.TokenTypeAccessToken,
			Scope:            splitScopes(*reqScopeFlag),
			TTL:              *ttlFlag,
			DPoPProof:        childProof,
			ParentDPoPProof:  parentProof,
			ExchangeURI:      exchangeURI,
		})
		if err != nil {
			if errors.Is(err, attenuation.ErrSupersetScopeDenied) {
				return renderPolicyDeny(stderr, "CONJOINER_SCOPE_ESCALATION_DENIED", fmt.Sprintf("requested scope violates attenuation invariant (not a strict subset): %v", err), "conjoiner explain scope --why", "Child scopes must be a strict subset of parent scopes (ChildScope = ParentScope ∩ RequestedScope).", "scope", *asJSON, *showWhy)
			}
			return renderPolicyDeny(stderr, "CONJOINER_TOKEN_EXCHANGE_DENIED", fmt.Sprintf("token exchange failed: %v", err), "conjoiner explain dpop --why", "Token exchange requires a valid, unexpired, DPoP-bound parent token.", "dpop", *asJSON, *showWhy)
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

	case "verify":
		verifyCmd := flag.NewFlagSet("token verify", flag.ContinueOnError)
		tokFlag := verifyCmd.String("token", "", "Token JWT string or '-' for stdin")
		asJSON := verifyCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON output/errors")
		showWhy := verifyCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(verifyCmd, args[1:], stdout, stderr, "Usage: conjoiner token verify --token <jwt|-> [--json]", "CONJOINER_TOKEN_VERIFY_FLAGS", "conjoiner token verify --token <jwt>"); !ok {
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
			return renderPolicyDeny(stderr, "CONJOINER_TOKEN_VERIFY_FAILED", fmt.Sprintf("Token verification failed: %v", err), "conjoiner token issue --scope <scopes>", "Tokens must carry a valid ML-DSA-87 broker signature and be unexpired and unrevoked.", "dpop", *asJSON, *showWhy)
		}
		if sErr := enforceTokenSessionIsolation(tok); sErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner token issue --scope <scopes>", "Tokens bound to another session cannot be presented across CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
		}

		enc, _ := json.MarshalIndent(tok, "", "  ")
		if *asJSON {
			_, _ = fmt.Fprintln(stdout, string(enc))
		} else {
			_, _ = fmt.Fprintln(stdout, "Token is VALID:")
			_, _ = fmt.Fprintln(stdout, string(enc))
		}
		return ux.ExitOK

	case "revoke":
		revokeCmd := flag.NewFlagSet("token revoke", flag.ContinueOnError)
		jtiFlag := revokeCmd.String("jti", "", "JTI of the token to revoke")
		reasonFlag := revokeCmd.String("reason", "manual CLI revocation", "Reason for token revocation")
		ttlFlag := revokeCmd.Duration("ttl", 24*time.Hour, "Revocation retention window (default: 24h)")
		allSessions := revokeCmd.Bool("all-sessions", false, "Apply revocation across all concurrent CONJOINER_SESSION_ID worktrees")
		asJSON := revokeCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
		showWhy := revokeCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(revokeCmd, args[1:], stdout, stderr, "Usage: conjoiner token revoke --jti <id> [--reason <reason>] [--ttl 24h] [--all-sessions]", "CONJOINER_TOKEN_REVOKE_FLAGS", "conjoiner token revoke --jti <id>"); !ok {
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

	default:
		return renderUsageErr(stderr, "CONJOINER_TOKEN_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown token subcommand %q", args[0]), "conjoiner token --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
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

func runGateCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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

		if code, ok := parseConjoinerFlags(execCmd, args[1:], stdout, stderr, "Usage: conjoiner gate exec (--pass <agentpass|-> | --token <jwt|-> --dpop <proof>) --tool <tool> --action <action> [--workflow-manifest <path>] [--dry-run] [--audit-log <path>] [--require-hardware-presence] [-- <args...>]", "CONJOINER_GATE_EXEC_FLAGS", "conjoiner gate exec --help"); !ok {
			return code
		}

		remainingArgs := execCmd.Args()

		if *toolFlag == "" || *actionFlag == "" || (*tokFlag == "" && *passFlag == "") {
			return renderUsageErr(stderr, "CONJOINER_GATE_MISSING_ARGS", "--tool, --action, and either --pass or (--token and --dpop) are required", "conjoiner gate exec --help", *asJSON, *showWhy)
		}

		if *passFlag != "" && *tokFlag != "" && *passFlag == "-" && *tokFlag == "-" {
			return renderUsageErr(stderr, "CONJOINER_GATE_STDIN_COLLISION", "cannot read both --pass and --token from stdin ('-')", "conjoiner gate exec --help", *asJSON, *showWhy)
		}

		passVal, pErr := resolveValueOrStdin(*passFlag, stdin, "--pass")
		if pErr != nil {
			return renderUsageErr(stderr, "CONJOINER_GATE_MISSING_ARGS", pErr.Error(), "conjoiner gate exec --help", *asJSON, *showWhy)
		}
		*passFlag = passVal

		tokVal, tErr := resolveValueOrStdin(*tokFlag, stdin, "--token")
		if tErr != nil {
			return renderUsageErr(stderr, "CONJOINER_GATE_MISSING_ARGS", tErr.Error(), "conjoiner gate exec --help", *asJSON, *showWhy)
		}
		*tokFlag = tokVal

		var brokerPubKey *mldsa.PublicKey
		var brokerKeys *RootKeyStorage
		if *passFlag != "" && *tokFlag == "" {
			var kErr error
			brokerKeys, kErr = getOrGenerateBrokerKeys()
			if kErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error: %v\n", kErr)
				return ux.ExitGeneralErr
			}
			brokerPubKey = brokerKeys.PublicKey
		} else {
			var kErr error
			brokerPubKey, kErr = resolveBrokerPublicKey()
			if kErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error: %v\n", kErr)
				return ux.ExitGeneralErr
			}
		}

		now := time.Now()
		var workflowManifest *attenuation.WorkflowManifest
		if *manifestFlag != "" {
			var mErr error
			workflowManifest, mErr = attenuation.LoadWorkflowManifest(*manifestFlag)
			if mErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error loading workflow manifest: %v\n", mErr)
				return ux.ExitGeneralErr
			}
		}

		if *passFlag != "" && *tokFlag == "" {
			passJWT := extractTokenString(*passFlag, "agentpass_token")
			pass, err := agentpass.Verify(passJWT, brokerPubKey, now)
			if err != nil {
				return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_INVALID", fmt.Sprintf("Error verifying AgentPass: %v", err), "conjoiner agentpass issue --scope <scopes>", "AgentPass signature or expiry check failed.", "dpop", *asJSON, *showWhy)
			}
			if sErr := enforceSessionIsolation(pass.SessionID); sErr != nil {
				return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "AgentPass bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
			}
			epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
			if envErr != nil {
				return renderInvalidPolicyError(args, stderr, envErr)
			}
			if epvpActive {
				if ttlErr := epvpPol.CheckTokenTTL(effectivePassToolTTL(pass)); ttlErr != nil {
					return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "AgentPass token_ttl exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *asJSON, *showWhy)
				}
			}

			// Pre-flight scope check: fail fast
			toolAction := fmt.Sprintf("tool:exec:%s", *toolFlag)
			if *actionFlag != "" {
				toolAction = fmt.Sprintf("tool:exec:%s:%s", *toolFlag, *actionFlag)
			}
			permSpecific, _ := pass.Permits(toolAction)
			permGeneric, _ := pass.Permits(fmt.Sprintf("tool:exec:%s", *toolFlag))
			permActionOnly, _ := pass.Permits(*actionFlag)
			if !permSpecific && !permGeneric && !permActionOnly {
				return renderPolicyDeny(stderr, "CONJOINER_SCOPE_DENIED", fmt.Sprintf("Gateway Rejection: tool '%s' (action: '%s') is not permitted under AgentPass scope [%s]", *toolFlag, *actionFlag, strings.Join(pass.Scope, ", ")), "conjoiner explain scope --why", "Requested tool action is outside the AgentPass granted scopes.", "scope", *asJSON, *showWhy)
			}

			if *reqHardwareFlag {
				pass.RequireHardware = true
			}

			// Hardware presence / biometric step-up check
			gate := agentpass.NewHardwareGate()
			ctx := context.Background()
			if err := gate.CheckAndAuthorize(ctx, pass, toolAction); err != nil {
				return renderPolicyDeny(stderr, "CONJOINER_HARDWARE_GATE_DENIED", fmt.Sprintf("Hardware gate authorization failed: %v", err), "conjoiner explain dpop --why", "Hardware presence authorization was denied or unavailable.", "dpop", *asJSON, *showWhy)
			}

			// Generate ephemeral DPoP keypair for this tool execution
			dpopKey, err := token.GenerateDPoPKey()
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "Error generating tool DPoP key: %v\n", err)
				return ux.ExitGeneralErr
			}

			mintPass := *pass
			mintPass.DPoPThumbprint = dpopKey.Thumbprint()

			actionToMint := toolAction
			if permSpecific {
				actionToMint = toolAction
			} else if permGeneric {
				actionToMint = fmt.Sprintf("tool:exec:%s", *toolFlag)
			} else if permActionOnly {
				actionToMint = *actionFlag
			}

			_, signedTok, err := agentpass.MintToolToken(&mintPass, actionToMint, brokerKeys.PrivateKey, now)
			if err != nil {
				return renderPolicyDeny(stderr, "CONJOINER_MINT_TOKEN_DENIED", fmt.Sprintf("Error minting tool execution token: %v", err), "conjoiner explain scope --why", "Tool execution token could not be minted under current pass constraints.", "scope", *asJSON, *showWhy)
			}

			proof, err := dpopKey.CreateProof("EXEC", fmt.Sprintf("tool://%s", *toolFlag), signedTok)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "Error creating DPoP proof: %v\n", err)
				return ux.ExitGeneralErr
			}
			dpopKey.Zeroize()

			*tokFlag = signedTok
			*dpopFlag = proof
		} else if *reqHardwareFlag {
			gate := agentpass.NewHardwareGate()
			toolAction := fmt.Sprintf("tool:exec:%s:%s", *toolFlag, *actionFlag)
			if err := gate.CheckAndAuthorize(context.Background(), &agentpass.AgentPass{
				SessionID:       resolveActiveSessionID(),
				RequireHardware: true,
			}, toolAction); err != nil {
				return renderPolicyDeny(stderr, "CONJOINER_HARDWARE_GATE_DENIED", fmt.Sprintf("Hardware gate authorization failed: %v", err), "conjoiner explain dpop --why", "Hardware presence authorization was denied or unavailable.", "dpop", *asJSON, *showWhy)
			}
		}

		var execImpl gateway.ToolExecutor
		if *dryRunFlag {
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
		if rawTokStr := extractTokenString(*tokFlag, "access_token"); rawTokStr != "" {
			if pt, pErr := token.ParseAndVerifyToken(rawTokStr, brokerPubKey, now.UTC()); pErr == nil {
				if sErr := enforceTokenSessionIsolation(pt); sErr != nil {
					return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Gateway Rejection: %v", sErr), "conjoiner token issue --scope <scopes>", "Tokens bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
				}
				parsedTok = pt
			}
		}

		ctx := context.Background()
		resp, err := gw.Execute(ctx, gateway.ToolInvocationRequest{
			Token:            extractTokenString(*tokFlag, "access_token"),
			DPoPProof:        *dpopFlag,
			ToolName:         *toolFlag,
			Action:           *actionFlag,
			Resource:         *resFlag,
			Arguments:        remainingArgs,
			WorkflowManifest: workflowManifest,
		})
		if err != nil {
			if aErr := appendGateAuditLog(*auditLogFlag, map[string]any{
				"status":  "denied",
				"dry_run": *dryRunFlag,
				"tool":    *toolFlag,
				"action":  *actionFlag,
				"error":   err.Error(),
			}); aErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error writing --audit-log: %v\n", aErr)
				return ux.ExitGeneralErr
			}
			return renderPolicyDeny(stderr, "CONJOINER_GATEWAY_REJECTED", fmt.Sprintf("Gateway Rejection: %v", err), "conjoiner explain scope --why", "Execution blocked by deterministic DPoP, scope, revocation, or path confinement policy.", "scope", *asJSON, *showWhy)
		}

		if *dryRunFlag {
			dryPayload := map[string]any{
				"status":                    "dry_run",
				"dry_run":                   true,
				"allowed":                   true,
				"execution_id":              resp.ExecutionID,
				"tool":                      *toolFlag,
				"action":                    *actionFlag,
				"resource":                  *resFlag,
				"require_hardware_presence": *reqHardwareFlag,
			}
			if parsedTok != nil {
				dryPayload["subject"] = parsedTok.Subject
				dryPayload["scope"] = parsedTok.Scope
			}
			if aErr := appendGateAuditLog(*auditLogFlag, dryPayload); aErr != nil {
				_, _ = fmt.Fprintf(stderr, "Error writing --audit-log: %v\n", aErr)
				return ux.ExitGeneralErr
			}
			enc, _ := json.MarshalIndent(dryPayload, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(enc))
			return ux.ExitOK
		}

		if aErr := appendGateAuditLog(*auditLogFlag, map[string]any{
			"status":       "executed",
			"execution_id": resp.ExecutionID,
			"tool":         *toolFlag,
			"action":       *actionFlag,
			"resource":     *resFlag,
		}); aErr != nil {
			_, _ = fmt.Fprintf(stderr, "Error writing --audit-log: %v\n", aErr)
			return ux.ExitGeneralErr
		}
		enc, _ := json.MarshalIndent(resp, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return ux.ExitOK

	default:
		return renderUsageErr(stderr, "CONJOINER_GATE_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown gate subcommand %q", args[0]), "conjoiner gate --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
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
	if lfi, err := root.Lstat(base); err == nil {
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

func splitScopes(raw string) []string {
	var out []string
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	for _, f := range fields {
		trimmed := strings.TrimSpace(f)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func runMandateCommand(args []string, stdout, stderr io.Writer) int {
	const mandateUsage = `Usage: conjoiner mandate compile [--ai] [--ceiling <scopes>] [--json] <natural-language-policy>

Subcommands:
  compile  Compile a natural language policy into deterministic capability scopes`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_MANDATE_SUBCOMMAND", "mandate subcommand is required (compile)", "conjoiner mandate --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, mandateUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "compile":
		return runMandateCompile(args[1:], stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_MANDATE_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown mandate subcommand %q", args[0]), "conjoiner mandate --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func runMandateCompile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("conjoiner mandate compile", flag.ContinueOnError)
	aiFlag := fs.Bool("ai", false, "Use local sovereign AI inference to compile instructions into scopes")
	ceilingFlag := fs.String("ceiling", "", "Comma-separated ceiling scopes bounding compiled output (required with --ai)")
	allowUnbounded := fs.Bool("allow-unbounded-ceiling", false, "Opt-out to permit mandate compile --ai without --ceiling (emits stderr WARN; blocked under CONJOINER_STRICT_MODE=1)")
	jsonFlag := fs.Bool("json", defaultJSONOutput(), "Output compiled capability scopes as JSON")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, "Usage: conjoiner mandate compile [--ai --ceiling <scopes>] [--allow-unbounded-ceiling] [--json] <instruction>", "CONJOINER_MANDATE_FLAGS", "conjoiner mandate compile --ceiling \"fs:read:./src\" \"read ./src\""); !ok {
		return code
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return renderUsageErr(stderr, "CONJOINER_MANDATE_MISSING_INSTRUCTION", "missing natural language policy instruction", "conjoiner mandate compile \"read ./src\"", *jsonFlag, *showWhy)
	}
	instruction := strings.Join(rest, " ")

	if *aiFlag && strings.TrimSpace(*ceilingFlag) == "" {
		if isConjoinerStrictMode() || !*allowUnbounded {
			return renderUsageErr(stderr, "CONJOINER_MANDATE_CEILING_REQUIRED",
				"--ceiling <scopes> is required by default with `mandate compile --ai` (pass --allow-unbounded-ceiling unless CONJOINER_STRICT_MODE=1)",
				"conjoiner mandate compile --ai --ceiling \"fs:read:./src\" \"read ./src\"", *jsonFlag, *showWhy)
		}
		_, _ = fmt.Fprintln(stderr, "WARN: --allow-unbounded-ceiling active on `mandate compile --ai`; AI scope output is unattenuated")
	}

	var (
		res *mandate.Result
		err error
	)
	if strings.TrimSpace(*ceilingFlag) != "" {
		ceilingSet, cErr := attenuation.NewScopeSet(splitScopes(*ceilingFlag)...)
		if cErr != nil {
			return renderUsageErr(stderr, "CONJOINER_MANDATE_INVALID_CEILING", fmt.Sprintf("invalid --ceiling: %v", cErr), "conjoiner mandate compile --ceiling \"fs:read:./src\" <instruction>", *jsonFlag, *showWhy)
		}
		res, err = mandate.CompileWithCeiling(context.Background(), instruction, *aiFlag, ceilingSet)
	} else {
		res, err = mandate.Compile(context.Background(), instruction, *aiFlag)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "conjoiner mandate compile failed: %v\n", err)
		return ux.ExitGeneralErr
	}

	if *jsonFlag {
		data, _ := json.MarshalIndent(res, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(data))
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Compiled Capability Scopes (%d):\n", len(res.Scopes))
	for _, s := range res.Scopes {
		_, _ = fmt.Fprintf(stdout, "  - %s\n", s)
	}
	if res.Advisory != "" {
		_, _ = fmt.Fprintln(stdout, "\n[Local Redacted AI Advisory]")
		_, _ = fmt.Fprintln(stdout, res.Advisory)
	}
	return ux.ExitOK
}

// MCP Shim & Proxy CLI subcommands
func runMCPShimCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
	_ = shimCmd.Bool("stdin", false, "Read JSON-RPC from standard input")
	asJSON := shimCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
	showWhy := shimCmd.Bool("why", false, "Show deep explanation on error")

	// Find "--" delimiter separating flags from target command
	var targetArgs []string
	flagArgs := args
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			if i+1 < len(args) {
				targetArgs = args[i+1:]
			}
			break
		}
	}

	const shimUsage = "Usage: conjoiner mcp shim [flags] -- <target-command> [args...]\n   or: mcp-conjoiner-proxy [flags] -- <target-command> [args...]"
	if code, ok := parseConjoinerFlags(shimCmd, flagArgs, stdout, stderr, shimUsage, "CONJOINER_MCP_SHIM_FLAGS", "conjoiner mcp shim --help"); !ok {
		return code
	}

	// If targetArgs was not separated by "--", check remaining positional args or --target-command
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

	var allowedScopes []string
	if strings.TrimSpace(*scopeFlag) != "" {
		allowedScopes = splitScopes(*scopeFlag)
	}

	tokStr := extractTokenString(*tokenFlag, "access_token")
	var brokerPubKey *mldsa.PublicKey
	// Only fall back to local broker key storage when CONJOINER_BROKER_PUBKEY is NOT pinned,
	// so least-privilege public-key-only verification is never shadowed by $HOME/.conjoiner/broker.mldsa87.key.
	if (tokStr != "" || strings.TrimSpace(os.Getenv("CONJOINER_TOKEN")) != "") &&
		strings.TrimSpace(os.Getenv("CONJOINER_BROKER_PUBKEY")) == "" {
		if pubKey, kErr := resolveBrokerPublicKey(); kErr == nil {
			brokerPubKey = pubKey
		}
	}

	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(args, stderr, envErr)
	}
	var policyMCPTools []string
	if epvpActive {
		if epvpPol.AllowedMCPTools == nil {
			policyMCPTools = []string{}
		} else {
			policyMCPTools = make([]string, len(epvpPol.AllowedMCPTools))
			copy(policyMCPTools, epvpPol.AllowedMCPTools)
		}
	}
	cfg := mcp.Config{
		TargetCommand:           targetArgs[0],
		TargetArgs:              targetArgs[1:],
		AllowedScopes:           allowedScopes,
		AllowedMCPTools:         policyMCPTools,
		Token:                   tokStr,
		SessionID:               resolveActiveSessionID(),
		BrokerPubKey:            brokerPubKey,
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
		_, _ = fmt.Fprintf(stderr, "Failed to initialize MCP shim: %v\n", err)
		return ux.ExitGeneralErr
	}

	ctx := context.Background()
	if err := shim.Run(ctx, stdin, stdout, stderr); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "MCP shim runtime error: %v\n", err)
		return ux.ExitGeneralErr
	}
	return ux.ExitOK
}

func runMCPCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
		auditCmd := flag.NewFlagSet("mcp audit", flag.ContinueOnError)
		manifestPath := auditCmd.String("manifest", "", "Path to MCP registry manifest JSON file")
		purge := auditCmd.Bool("purge", false, "Purge detected poisoned or SSRF upstream entries from the manifest")
		dryRun := auditCmd.Bool("dry-run", false, "Simulate purge without writing changes")
		outputJSON := auditCmd.Bool("json", defaultJSONOutput(), "Emit audit results as JSON")
		showWhy := auditCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(auditCmd, args[1:], stdout, stderr, "Usage: conjoiner mcp audit --manifest <path> [--purge] [--dry-run] [--json]", "CONJOINER_MCP_AUDIT_FLAGS", "conjoiner mcp audit --manifest ./mcp.json"); !ok {
			return code
		}
		if auditCmd.NArg() > 0 {
			return renderUsageErr(stderr, "CONJOINER_MCP_AUDIT_ARGS", fmt.Sprintf("unexpected argument %q", auditCmd.Arg(0)), "conjoiner mcp audit --manifest ./mcp.json", *outputJSON, *showWhy)
		}
		if *manifestPath == "" {
			return renderUsageErr(stderr, "CONJOINER_MCP_AUDIT_MISSING_MANIFEST", "--manifest <path> is required", "conjoiner mcp audit --manifest ./mcp.json", *outputJSON, *showWhy)
		}

		auditor := guard.NewRegistryAuditor(nil, nil)
		ctx := context.Background()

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
	case "shim":
		return runMCPShimCommand(args[1:], stdin, stdout, stderr)
	case "pin":
		return runMCPPinCommand(args[1:], stdin, stdout, stderr)
	case "oauth-check":
		return runMCPOAuthCheckCommand(args[1:], stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_MCP_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown mcp subcommand %q", args[0]), "conjoiner mcp --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func extractTokenString(input, key string) string {
	trimmed := strings.TrimSpace(input)
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			if tok, ok := parsed[key].(string); ok {
				return tok
			}
			if tok, ok := parsed["access_token"].(string); ok {
				return tok
			}
		}
	}
	return trimmed
}

func runAgentPassCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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

	if args[0] == "exec" {
		return runGateCommand(append([]string{"exec"}, args[1:]...), stdin, stdout, stderr)
	}

	now := time.Now()

	switch args[0] {
	case "issue":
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

		if code, ok := parseConjoinerFlags(issueCmd, args[1:], stdout, stderr, "Usage: conjoiner agentpass issue --scope <scopes> [--supervisor <name>] [--ttl 1h] [--json]", "CONJOINER_AGENTPASS_ISSUE_FLAGS", "conjoiner agentpass issue --scope fs:read:./src"); !ok {
			return code
		}
		if issueCmd.NArg() > 0 {
			return renderUsageErr(stderr, "CONJOINER_AGENTPASS_ISSUE_ARGS", fmt.Sprintf("unexpected argument %q", issueCmd.Arg(0)), "conjoiner agentpass issue --scope <scopes>", *jsonFlag, *showWhy)
		}

		supervisor := *supFlag
		if supervisor == "" {
			supervisor = os.Getenv("USER")
			if supervisor == "" {
				supervisor = "local-developer"
			}
		}

		if *scopeFlag == "" {
			return renderUsageErr(stderr, "CONJOINER_AGENTPASS_MISSING_SCOPE", "--scope is required", "conjoiner agentpass issue --scope fs:read:./src", *jsonFlag, *showWhy)
		}
		epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
		if envErr != nil {
			return renderInvalidPolicyError(args, stderr, envErr)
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

		dpopThumb := *dpopFlag
		var dpopKey *token.DPoPKey
		if dpopThumb == "" {
			dpopKey, err = token.GenerateDPoPKey()
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "Error generating DPoP key: %v\n", err)
				return ux.ExitGeneralErr
			}
			dpopThumb = dpopKey.Thumbprint()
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
				output["dpop_key"] = map[string]string{
					"thumbprint": dpopKey.Thumbprint(),
					"alg":        dpopKey.JWK().Alg,
					"jwk_pub":    dpopKey.JWK().Pub,
					"priv":       base64.RawURLEncoding.EncodeToString(dpopKey.PrivateKey.Bytes()),
				}
			}
			enc, _ := json.MarshalIndent(output, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(enc))
		} else {
			_, _ = fmt.Fprintln(stdout, signed)
		}
		return ux.ExitOK

	case "attenuate":
		attenuateCmd := flag.NewFlagSet("agentpass attenuate", flag.ContinueOnError)
		parentFlag := attenuateCmd.String("parent", "", "Parent AgentPass JWT, JSON, or '-' for stdin")
		reqScopeFlag := attenuateCmd.String("requested-scope", "", "Attenuated subset scopes (comma-separated)")
		childAgentFlag := attenuateCmd.String("child-agent", "", "Child subagent ID (default: generated)")
		dpopFlag := attenuateCmd.String("dpop-thumbprint", "", "Child DPoP thumbprint")
		ttlFlag := attenuateCmd.Duration("ttl", 30*time.Minute, "Child pass lifetime")
		jsonFlag := attenuateCmd.Bool("json", defaultJSONOutput(), "Output detailed JSON metadata")
		showWhy := attenuateCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(attenuateCmd, args[1:], stdout, stderr, "Usage: conjoiner agentpass attenuate --parent <jwt|json|-> --requested-scope <scopes> [--ttl 30m] [--json]", "CONJOINER_AGENTPASS_ATTENUATE_FLAGS", "conjoiner agentpass attenuate --parent <jwt> --requested-scope <scopes>"); !ok {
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
			return renderInvalidPolicyError(args, stderr, envErr)
		}

		keys, err := getOrGenerateBrokerKeys()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error acquiring broker keys: %v\n", err)
			return ux.ExitGeneralErr
		}

		parentJWT := extractTokenString(parentVal, "agentpass_token")
		parentPass, err := agentpass.Verify(parentJWT, keys.PublicKey, now)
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

		dpopThumb := *dpopFlag
		var dpopKey *token.DPoPKey
		if dpopThumb == "" {
			dpopKey, err = token.GenerateDPoPKey()
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "Error generating child DPoP key: %v\n", err)
				return ux.ExitGeneralErr
			}
			dpopThumb = dpopKey.Thumbprint()
		}

		childOpts := agentpass.AttenuateOptions{
			RequestedScope: splitScopes(*reqScopeFlag),
			ChildAgentID:   *childAgentFlag,
			ChildDPoPThumb: dpopThumb,
			Lifetime:       *ttlFlag,
		}

		parentForAtten := *parentPass
		if epvpActive && epvpPol.MaxDelegationDepth > 0 && parentForAtten.MaxDepth > epvpPol.MaxDelegationDepth {
			parentForAtten.MaxDepth = epvpPol.MaxDelegationDepth
		}
		childPass, childSigned, err := agentpass.AttenuatePass(&parentForAtten, childOpts, keys.PrivateKey, now)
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
				output["dpop_key"] = map[string]string{
					"thumbprint": dpopKey.Thumbprint(),
					"alg":        dpopKey.JWK().Alg,
					"jwk_pub":    dpopKey.JWK().Pub,
					"priv":       base64.RawURLEncoding.EncodeToString(dpopKey.PrivateKey.Bytes()),
				}
			}
			enc, _ := json.MarshalIndent(output, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(enc))
		} else {
			_, _ = fmt.Fprintln(stdout, childSigned)
		}
		return ux.ExitOK

	case "verify":
		verifyCmd := flag.NewFlagSet("agentpass verify", flag.ContinueOnError)
		passFlag := verifyCmd.String("pass", "", "AgentPass JWT string, JSON, or '-' for stdin")
		asJSON := verifyCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON errors")
		showWhy := verifyCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(verifyCmd, args[1:], stdout, stderr, "Usage: conjoiner agentpass verify --pass <jwt|json|->", "CONJOINER_AGENTPASS_VERIFY_FLAGS", "conjoiner agentpass verify --pass <jwt>"); !ok {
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

		passJWT := extractTokenString(passVal, "agentpass_token")
		pass, err := agentpass.Verify(passJWT, pubKey, now)
		if err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_VERIFY_FAILED", fmt.Sprintf("Verification failed: %v", err), "conjoiner agentpass issue --scope <scopes>", "AgentPass failed cryptographic signature or expiration checks.", "dpop", *asJSON, *showWhy)
		}
		if sErr := enforceSessionIsolation(pass.SessionID); sErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "AgentPass bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
		}

		enc, _ := json.MarshalIndent(pass, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return ux.ExitOK

	case "mint-token":
		mintCmd := flag.NewFlagSet("agentpass mint-token", flag.ContinueOnError)
		passFlag := mintCmd.String("pass", "", "AgentPass JWT string, JSON, or '-' for stdin")
		actionFlag := mintCmd.String("action", "", "Tool action scope (e.g. 'git:commit', 'tool:exec:cat')")
		dryRunFlag := mintCmd.Bool("dry-run", false, "Check AgentPass scope and hardware gate without minting a token")
		rawFlag := mintCmd.Bool("raw", false, "Print bare signed task token string only")
		mintCmd.BoolVar(rawFlag, "q", false, "Alias for --raw")
		asJSON := mintCmd.Bool("json", defaultJSONOutput(), "Emit structured JSON output/errors")
		showWhy := mintCmd.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(mintCmd, args[1:], stdout, stderr, "Usage: conjoiner agentpass mint-token --pass <jwt|json|-> --action <tool:action> [--dry-run] [-q|--raw]", "CONJOINER_AGENTPASS_MINT_FLAGS", "conjoiner agentpass mint-token --pass <jwt> --action <tool:action>"); !ok {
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

		passJWT := extractTokenString(passVal, "agentpass_token")
		pass, err := agentpass.Verify(passJWT, pubKey, now)
		if err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_AGENTPASS_INVALID", fmt.Sprintf("Error verifying AgentPass: %v", err), "conjoiner agentpass issue --scope <scopes>", "AgentPass failed cryptographic verification.", "dpop", *asJSON, *showWhy)
		}
		if sErr := enforceSessionIsolation(pass.SessionID); sErr != nil {
			return renderPolicyDeny(stderr, "CONJOINER_SESSION_ISOLATION_DENIED", fmt.Sprintf("Session isolation check failed: %v", sErr), "conjoiner agentpass issue --scope <scopes>", "AgentPass bound to another session cannot cross CONJOINER_SESSION_ID boundaries.", "dpop", *asJSON, *showWhy)
		}
		epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
		if envErr != nil {
			return renderInvalidPolicyError(args, stderr, envErr)
		}
		if epvpActive {
			if ttlErr := epvpPol.CheckTokenTTL(effectivePassToolTTL(pass)); ttlErr != nil {
				return renderPolicyDeny(stderr, "CONJOINER_POLICY_TTL_DENIED", ttlErr.Error(), "conjoiner policy validate --stdin", "AgentPass token_ttl exceeds BONJOSKI_POLICY_CONJOINER max_token_ttl_seconds.", "scope", *asJSON, *showWhy)
			}
		}

		// Pre-flight scope check: fail fast before prompting for hardware biometrics
		permitted, err := pass.Permits(*actionFlag)
		if err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_SCOPE_EVAL_ERROR", fmt.Sprintf("Error evaluating tool action: %v", err), "conjoiner explain scope --why", "Action scope could not be validated against AgentPass.", "scope", *asJSON, *showWhy)
		}
		if !permitted {
			return renderPolicyDeny(stderr, "CONJOINER_SCOPE_DENIED", fmt.Sprintf("action '%s' is not permitted under AgentPass scope [%s]", *actionFlag, strings.Join(pass.Scope, ", ")), "conjoiner explain scope --why", "Requested action is outside the AgentPass granted scopes.", "scope", *asJSON, *showWhy)
		}

		// Hardware presence / biometric step-up check
		gate := agentpass.NewHardwareGate()
		ctx := context.Background()
		if err := gate.CheckAndAuthorize(ctx, pass, *actionFlag); err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_HARDWARE_GATE_DENIED", fmt.Sprintf("Hardware gate authorization failed: %v", err), "conjoiner explain dpop --why", "Hardware presence authorization was denied.", "dpop", *asJSON, *showWhy)
		}

		if *dryRunFlag {
			dryOut := map[string]any{
				"status":    "dry_run",
				"dry_run":   true,
				"permitted": true,
				"action":    *actionFlag,
				"pass_id":   pass.PassID,
				"agent_id":  pass.AgentID,
			}
			enc, _ := json.MarshalIndent(dryOut, "", "  ")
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

		output := map[string]any{
			"task_token": signedTok,
			"jti":        tok.JTI,
			"sub":        tok.Subject,
			"scope":      tok.Scope,
			"expires_in": tok.ExpiresAt - now.Unix(),
			"cnf":        tok.CNF,
		}
		enc, _ := json.MarshalIndent(output, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
		return ux.ExitOK

	default:
		return renderUsageErr(stderr, "CONJOINER_AGENTPASS_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown agentpass subcommand %q", args[0]), "conjoiner agentpass --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

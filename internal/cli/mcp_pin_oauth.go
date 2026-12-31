package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/mcp"
	"github.com/bonjoski/conjoiner/pkg/mcp/guard"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

func hasDuplicateJSONKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		isObj      bool
		expectKey  bool
		seenFields map[string]bool
	}
	var stack []frame

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}

		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.isObj && top.expectKey {
				if delim, ok := tok.(json.Delim); ok && delim == '}' {
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && stack[len(stack)-1].isObj {
						stack[len(stack)-1].expectKey = true
					}
					continue
				}
				keyStr, ok := tok.(string)
				if !ok || top.seenFields[keyStr] {
					return true
				}
				top.seenFields[keyStr] = true
				top.expectKey = false
				continue
			}
		}

		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, frame{isObj: true, expectKey: true, seenFields: make(map[string]bool)})
			case '[':
				stack = append(stack, frame{isObj: false})
			case ']', '}':
				if len(stack) == 0 {
					return true
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}

		if len(stack) > 0 && stack[len(stack)-1].isObj {
			stack[len(stack)-1].expectKey = true
		}
	}
}

func extractRawToolsFromPayload(raw []byte) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty tools payload")
	}
	if len(trimmed) > mcp.MaxToolSchemaPayloadBytes*16 {
		return nil, mcp.ErrSchemaTooLarge
	}
	if hasDuplicateJSONKeys(trimmed) {
		return nil, errors.New("duplicate JSON keys rejected in tools payload")
	}
	if trimmed[0] == '[' {
		var tools []json.RawMessage
		if err := json.Unmarshal(trimmed, &tools); err != nil {
			return nil, fmt.Errorf("invalid tools array JSON: %w", err)
		}
		return tools, nil
	}

	var envelope struct {
		Tools  []json.RawMessage `json:"tools"`
		Result *struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, fmt.Errorf("invalid tools JSON object: %w", err)
	}
	if envelope.Result != nil && len(envelope.Result.Tools) > 0 {
		return envelope.Result.Tools, nil
	}
	if len(envelope.Tools) > 0 {
		return envelope.Tools, nil
	}
	// Single tool object fallback if it contains a "name" field.
	var single map[string]any
	if err := json.Unmarshal(trimmed, &single); err == nil {
		if _, hasName := single["name"].(string); hasName {
			return []json.RawMessage{trimmed}, nil
		}
	}
	return nil, errors.New("no tools found in payload (expected {\"tools\":[...]}, {\"result\":{\"tools\":[...]}}, or [...])")
}

func runMCPPinCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp pin", flag.ContinueOnError)
	manifestFlag := fs.String("manifest", "", "Path to tools/list JSON payload or '-' for stdin")
	serverIDFlag := fs.String("server-id", "", "Logical MCP server ID")
	oauthIssuerFlag := fs.String("oauth-issuer", "", "Optional pinned HTTPS OAuth issuer URL")
	outFlag := fs.String("out", "", "Atomically upsert pins into target JSON file (mode 0600)")
	verifyFlag := fs.Bool("verify", false, "Verify --manifest tools against --pins instead of computing/updating pins")
	pinsFlag := fs.String("pins", "", "Path to existing pin manifest JSON (for --verify)")
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit JSON output")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	const pinUsage = "Usage: conjoiner mcp pin --manifest <tools.json|-> --server-id <id> [--oauth-issuer <https://...>] [--out <pins.json>] [--verify --pins <pins.json>] [--json]"
	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, pinUsage, "CONJOINER_MCP_PIN_FLAGS", "conjoiner mcp pin --help"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_MCP_PIN_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), pinUsage, *asJSON, *showWhy)
	}
	if strings.TrimSpace(*manifestFlag) == "" || strings.TrimSpace(*serverIDFlag) == "" {
		return renderUsageErr(stderr, "CONJOINER_MCP_PIN_MISSING_ARGS", "--manifest and --server-id are required", pinUsage, *asJSON, *showWhy)
	}

	rawTools, code := readMCPToolsPayload(*manifestFlag, stdin, stdout, stderr, *asJSON, *showWhy)
	if code != 0 {
		return code
	}

	if *verifyFlag {
		return verifyMCPToolPins(rawTools, *pinsFlag, *outFlag, *serverIDFlag, pinUsage, stdout, stderr, *asJSON, *showWhy)
	}

	return writeMCPToolPins(rawTools, *serverIDFlag, *oauthIssuerFlag, *outFlag, pinUsage, stdout, stderr, *asJSON, *showWhy)
}

func readMCPToolsPayload(manifestPath string, stdin io.Reader, _, stderr io.Writer, asJSON, showWhy bool) ([]json.RawMessage, int) {
	const maxManifestRead = mcp.MaxToolSchemaPayloadBytes * 16
	var rawPayload []byte
	var err error
	if strings.TrimSpace(manifestPath) == "-" {
		rawPayload, err = io.ReadAll(io.LimitReader(stdin, maxManifestRead+1))
	} else {
		rawPayload, err = readRegularConfinedManifest(manifestPath, maxManifestRead)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Failed reading tools manifest: %v\n", err)
		return nil, ux.ExitGeneralErr
	}
	if len(rawPayload) > maxManifestRead {
		return nil, renderPolicyDeny(stderr, "CONJOINER_MCP_SCHEMA_PIN_DENIED", fmt.Sprintf("Tools manifest exceeds %d byte cap", maxManifestRead), "conjoiner explain mcp --why", "MCP schema manifests are capped to prevent memory exhaustion.", "mcp", asJSON, showWhy)
	}
	rawTools, err := extractRawToolsFromPayload(rawPayload)
	if err != nil {
		return nil, renderPolicyDeny(stderr, "CONJOINER_MCP_SCHEMA_PIN_DENIED", fmt.Sprintf("Invalid tools manifest: %v", err), "conjoiner explain mcp --why", "MCP schema pinning requires valid JSON-RPC tools/list tool definitions.", "mcp", asJSON, showWhy)
	}
	return rawTools, 0
}

func readRegularConfinedManifest(manifestPath string, maxBytes int64) ([]byte, error) {
	cleaned := filepath.Clean(strings.TrimSpace(manifestPath))
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("invalid manifest path %q", manifestPath)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory manifest directory %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlinked or non-regular manifest %s", cleaned)
	}
	f, err := root.OpenFile(base, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, fmt.Errorf("refusing manifest whose file identity changed during open: %s", cleaned)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}

func verifyMCPToolPins(rawTools []json.RawMessage, pinsFlag, outFlag, serverID, pinUsage string, stdout, stderr io.Writer, asJSON, showWhy bool) int {
	pinsPath := strings.TrimSpace(pinsFlag)
	if pinsPath == "" {
		pinsPath = strings.TrimSpace(outFlag)
	}
	if pinsPath == "" {
		return renderUsageErr(stderr, "CONJOINER_MCP_PIN_MISSING_PINS", "--pins <path> is required with --verify", pinUsage, asJSON, showWhy)
	}
	store, err := mcp.LoadPinStore(pinsPath, serverID)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_MCP_SCHEMA_PIN_DENIED", fmt.Sprintf("Failed loading pin store: %v", err), "conjoiner mcp pin --help", "Schema pin manifest failed integrity, permission, or symlink checks.", "mcp", asJSON, showWhy)
	}
	for _, entry := range rawTools {
		if err := store.VerifyToolEntry(entry); err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_SCHEMA_PIN_DENIED", fmt.Sprintf("MCP schema pin verification failed: %v", err), "conjoiner explain mcp --why", "Tool definitions must match pinned canonical JCS SHA-512 hashes without smuggling or drift.", "mcp", asJSON, showWhy)
		}
	}
	if asJSON {
		out, _ := json.MarshalIndent(map[string]any{
			"status":    "verified",
			"server_id": serverID,
			"tools":     len(rawTools),
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(out))
	} else {
		_, _ = fmt.Fprintf(stdout, "✓ Verified %d MCP tool schema pins for server %q\n", len(rawTools), serverID)
	}
	return ux.ExitOK
}

func writeMCPToolPins(rawTools []json.RawMessage, serverID, oauthIssuer, outFlag, pinUsage string, stdout, stderr io.Writer, asJSON, showWhy bool) int {
	normIssuer, err := mcp.NormalizePinnedOAuthIssuer(oauthIssuer, false)
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_MCP_OAUTH_DENIED", fmt.Sprintf("Invalid --oauth-issuer: %v", err), pinUsage, "Pinned OAuth issuers must use a clean https:// origin with no userinfo, query, or fragment.", "mcp", asJSON, showWhy)
	}

	pins := make([]mcp.ToolPin, 0, len(rawTools))
	for _, entry := range rawTools {
		toolName, trimmedEntry, err := mcp.ValidateToolEntryPayload(entry)
		if err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_SCHEMA_PIN_DENIED", fmt.Sprintf("Refusing unsafe tool definition: %v", err), pinUsage, "MCP schema pins reject oversized, duplicate-key, smuggling, or prompt-injection payloads.", "mcp", asJSON, showWhy)
		}
		digest, err := mcp.CanonicalToolSchemaSHA512(trimmedEntry)
		if err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_SCHEMA_PIN_DENIED", fmt.Sprintf("Failed canonicalizing tool %q: %v", toolName, err), pinUsage, "MCP schema payloads must be <= 256 KiB valid UTF-8 JSON without duplicate or colliding keys.", "mcp", asJSON, showWhy)
		}
		pins = append(pins, mcp.ToolPin{
			ServerID:     strings.TrimSpace(serverID),
			ToolName:     toolName,
			SchemaSHA512: digest,
			OAuthIssuer:  normIssuer,
		})
	}

	if strings.TrimSpace(outFlag) != "" {
		if err := mcp.UpsertToolPins(outFlag, pins); err != nil {
			_, _ = fmt.Fprintf(stderr, "Failed writing pin store %s: %v\n", outFlag, err)
			return ux.ExitGeneralErr
		}
	}

	manifest := mcp.ToolPinManifest{
		SchemaVersion: mcp.ToolPinSchemaVersion,
		Pins:          pins,
	}
	if asJSON || strings.TrimSpace(outFlag) == "" {
		enc, _ := json.MarshalIndent(manifest, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
	} else {
		_, _ = fmt.Fprintf(stdout, "✓ Pinned %d MCP tool(s) for server %q into %s\n", len(pins), serverID, outFlag)
	}
	return ux.ExitOK
}

func runMCPOAuthCheckCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp oauth-check", flag.ContinueOnError)
	pinnedIssuerFlag := fs.String("pinned-issuer", "", "Expected pinned HTTPS OAuth issuer URL")
	issuerFlag := fs.String("issuer", "", "Candidate OAuth issuer or discovery URL to verify")
	discoverFlag := fs.Bool("discover", false, "Fetch /.well-known/oauth-authorization-server via fail-closed SSRF gatekeeper")
	returnURLFlag := fs.String("return-url", "", "Optional dynamic OAuth return/callback URL to validate")
	allowedReturnHostsFlag := fs.String("allowed-return-hosts", "", "Comma-separated allowlisted return URL hosts")
	allowLoopbackFlag := fs.Bool("allow-loopback-test", false, "Allow loopback HTTP/IPs strictly for local testing")
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit JSON output")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	const usage = "Usage: conjoiner mcp oauth-check --pinned-issuer <https://...> [--issuer <url>] [--discover] [--return-url <url> --allowed-return-hosts <hosts>] [--allow-loopback-test] [--json]"
	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, usage, "CONJOINER_MCP_OAUTH_FLAGS", "conjoiner mcp oauth-check --help"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_MCP_OAUTH_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), usage, *asJSON, *showWhy)
	}
	if strings.TrimSpace(*pinnedIssuerFlag) == "" {
		return renderUsageErr(stderr, "CONJOINER_MCP_OAUTH_MISSING_ISSUER", "--pinned-issuer is required", usage, *asJSON, *showWhy)
	}

	gatekeeper, err := guard.NewOAuthDiscoveryGatekeeper(guard.OAuthDiscoveryConfig{
		PinnedIssuer:            *pinnedIssuerFlag,
		AllowLoopbackForTesting: *allowLoopbackFlag,
		Timeout:                 5 * time.Second,
	})
	if err != nil {
		return renderPolicyDeny(stderr, "CONJOINER_MCP_OAUTH_DENIED", fmt.Sprintf("Pinned issuer rejected: %v", err), "conjoiner explain mcp --why", "OAuth issuers must use HTTPS and resolve strictly outside RFC 1918, loopback, CGNAT, and IMDS subnets.", "mcp", *asJSON, *showWhy)
	}

	target := strings.TrimSpace(*issuerFlag)
	if target == "" {
		target = strings.TrimSpace(*pinnedIssuerFlag)
	}
	if !*discoverFlag {
		if _, err := guard.ValidatePinnedIssuer(target, *pinnedIssuerFlag, *allowLoopbackFlag); err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_OAUTH_DENIED", fmt.Sprintf("Issuer pin check failed: %v", err), "conjoiner explain mcp --why", "Candidate OAuth issuer must exactly match the pinned HTTPS origin.", "mcp", *asJSON, *showWhy)
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var meta *guard.OAuthMetadata
	if *discoverFlag {
		meta, err = gatekeeper.DiscoverMetadata(reqCtx, target)
		if err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_OAUTH_DENIED", fmt.Sprintf("OAuth discovery blocked: %v", err), "conjoiner explain mcp --why", "OAuth discovery blocks HTTP redirects (ErrUseLastResponse), mismatched issuers, and private/IMDS dial targets.", "mcp", *asJSON, *showWhy)
		}
	}

	if strings.TrimSpace(*returnURLFlag) != "" {
		var allowedHosts []string
		for _, h := range strings.Split(*allowedReturnHostsFlag, ",") {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				allowedHosts = append(allowedHosts, trimmed)
			}
		}
		if _, err := guard.ValidateReturnURL(reqCtx, *returnURLFlag, guard.ReturnURLPolicy{
			AllowedHosts:      allowedHosts,
			AllowLoopbackHTTP: *allowLoopbackFlag,
		}); err != nil {
			return renderPolicyDeny(stderr, "CONJOINER_MCP_OAUTH_DENIED", fmt.Sprintf("Return URL denied: %v", err), "conjoiner explain mcp --why", "OAuth return URLs must match explicit allowed hosts and never resolve to private, loopback, CGNAT, or IMDS IPs.", "mcp", *asJSON, *showWhy)
		}
	}

	result := map[string]any{
		"status":        "verified",
		"pinned_issuer": *pinnedIssuerFlag,
		"checked":       target,
		"discovered":    *discoverFlag,
	}
	if meta != nil {
		result["metadata"] = meta
	}
	if strings.TrimSpace(*returnURLFlag) != "" {
		result["return_url"] = *returnURLFlag
	}

	if *asJSON {
		enc, _ := json.MarshalIndent(result, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
	} else {
		_, _ = fmt.Fprintf(stdout, "✓ OAuth issuer & SSRF checks passed for %s\n", *pinnedIssuerFlag)
	}
	return ux.ExitOK
}

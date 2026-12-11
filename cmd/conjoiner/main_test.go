package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/conjoiner/pkg/agentpass"
	"github.com/bonjoski/conjoiner/pkg/mandate"
	"github.com/bonjoski/conjoiner/pkg/mcp"
	"github.com/bonjoski/conjoiner/pkg/token"
)

func TestMandateCompile_Integration(t *testing.T) {
	instruction := "Read /workspace and execute git status with AI review"
	res, err := mandate.Compile(context.Background(), instruction, true)
	if err != nil {
		t.Fatalf("mandate.Compile failed: %v", err)
	}

	if len(res.Scopes) == 0 {
		t.Fatalf("expected compiled scopes, got 0")
	}

	foundRead := false
	foundGit := false
	for _, s := range res.Scopes {
		if strings.HasPrefix(s, "fs:read") {
			foundRead = true
		}
		if strings.HasPrefix(s, "tool:exec:git") {
			foundGit = true
		}
	}

	if !foundRead {
		t.Errorf("expected fs:read scope in %v", res.Scopes)
	}
	if !foundGit {
		t.Errorf("expected tool:exec:git scope in %v", res.Scopes)
	}
	if res.Advisory == "" {
		t.Errorf("expected non-empty AI advisory")
	}
}

func TestMCPShimCommand_PresenceAndManifestFlags(t *testing.T) {
	// Verify mcp-shim accepts --require-hardware-presence and --target-command
	// We test by configuring a dry-run invocation with invalid command
	tmpDir := t.TempDir()
	manifestPath := tmpDir + "/test_manifest.json"
	manifestContent := `{"workflow_id":"test","permitted_scopes":["tool:exec:ok"]}`
	if err := os.WriteFile(manifestPath, []byte(manifestContent), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := mcp.Config{
		TargetCommand:           "/bin/echo",
		AllowedScopes:           []string{"tool:exec:ok"},
		RequireHardwarePresence: true,
		WorkflowManifestPath:    manifestPath,
	}

	shim, err := mcp.NewTransportShim(cfg)
	if err != nil {
		t.Fatalf("failed initializing shim with CLI config: %v", err)
	}
	if shim == nil {
		t.Fatal("expected non-nil shim")
	}
}

// TestEndToEndLifecycle_ZeroBackgroundWorkloadIdentityWorkflowScopeSanitizer validates the full
// end-to-end lifecycle under RFC-2026-11-17-37:
// 1. Workload identity minting with unique UUID JTI, SPIFFE subject, DPoP binding, and 30s TTL.
// 2. Zero-Background-Authority hardware presence gating (unprompted background calls fail closed while locked).
// 3. Workflow-bound scope attenuation (blocking unauthorized state mutations like MR approve).
// 4. Outbound finding secret sanitization ([REDACTED_SECRET]) and JTI trace injection.
// 5. Instant sub-minute JTI revocation (subsequent calls fail closed immediately).
func TestEndToEndLifecycle_ZeroBackgroundWorkloadIdentityWorkflowScopeSanitizer(t *testing.T) {
	tmpDir := t.TempDir()
	auditLogPath := filepath.Join(tmpDir, "audit.log")
	manifestPath := filepath.Join(tmpDir, "code_review_manifest.json")

	// Step 1: Workload Identity Minting with JTI
	brokerPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("failed generating broker keypair: %v", err)
	}
	brokerPub := brokerPriv.PublicKey()

	dpopKey, err := token.GenerateDPoPKey()
	if err != nil {
		t.Fatalf("failed generating dpop key: %v", err)
	}

	sessionID := "e2e-session-78a1bc"
	grantedScopes := []string{
		"git:read",
		"tool:exec:security_scan",
		"merge_request:read",
		"merge_request:approve",
		"ci:trigger",
	}

	tok, tokenJWT, err := token.MintWorkloadIdentity(sessionID, dpopKey.PublicKey, grantedScopes, brokerPriv)
	if err != nil {
		t.Fatalf("failed minting workload identity: %v", err)
	}

	if tok.Subject != "spiffe://bonjo.dev/agent/"+sessionID {
		t.Fatalf("unexpected SPIFFE subject: %s", tok.Subject)
	}
	if len(tok.JTI) != 36 || tok.JTI[14] != '4' {
		t.Fatalf("unexpected JTI UUID format: %s", tok.JTI)
	}
	if time.Duration(tok.ExpiresAt-tok.IssuedAt)*time.Second != token.DefaultTTL {
		t.Fatalf("expected 30s TTL, got %d seconds", tok.ExpiresAt-tok.IssuedAt)
	}
	if !tok.VerifyDPoPBinding(dpopKey.Thumbprint()) {
		t.Fatal("DPoP key confirmation thumbprint binding failed")
	}

	// Step 2 & 3 Setup: Write workflow manifest forbidding mutations
	manifestContent := `{
		"workflow_id": "wf-code-review-v1",
		"permitted_scopes": [
			"git:read",
			"tool:exec:security_scan",
			"merge_request:read"
		],
		"forbidden_mutations": [
			"merge_request:approve",
			"ci:trigger",
			"repository:push"
		]
	}`
	if err := os.WriteFile(manifestPath, []byte(manifestContent), 0600); err != nil {
		t.Fatalf("failed writing manifest: %v", err)
	}

	revStore := token.NewMemoryRevocationStore()
	cfg := mcp.Config{
		TargetCommand:           "/bin/cat",
		Token:                   tokenJWT,
		BrokerPubKey:            brokerPub,
		RequireHardwarePresence: true,
		WorkflowManifestPath:    manifestPath,
		ScrubSecrets:            true,
		AuditLogPath:            auditLogPath,
		SessionID:               sessionID,
		RevocationStore:         revStore,
	}

	shim, err := mcp.NewTransportShim(cfg)
	if err != nil {
		t.Fatalf("failed constructing transport shim: %v", err)
	}

	// Step 2: Zero-Background Hardware Presence Gating
	t.Setenv("MOCK_LOCK_STATE", "locked")

	scanCall := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"security_scan","arguments":{}}}`
	var serverIn, clientOut bytes.Buffer
	if shim.HandleInboundLine([]byte(scanCall), &serverIn, &clientOut) {
		t.Fatal("expected unattended call to be blocked while workstation locked")
	}

	var lockErrResp mcp.JSONRPCMessage
	if err := json.Unmarshal(clientOut.Bytes(), &lockErrResp); err != nil {
		t.Fatalf("failed parsing lock error: %v", err)
	}
	if lockErrResp.Error == nil || lockErrResp.Error.Code != mcp.ErrCodePolicyViolation {
		t.Fatalf("expected ErrCodePolicyViolation (-32001), got: %+v", lockErrResp.Error)
	}

	// Verify audit log recorded the blocked background attempt
	auditData, err := os.ReadFile(auditLogPath)
	if err != nil || !strings.Contains(string(auditData), "security_scan") {
		t.Fatalf("expected blocked presence call recorded in audit log: %s", string(auditData))
	}

	// Step 3: Workstation unlocked -> Workflow Manifest Mutation Gating
	t.Setenv("MOCK_LOCK_STATE", "unlocked")

	// Attempt unauthorized state mutation (merge_request:approve)
	approveCall := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"merge_request:approve","arguments":{"mr_id":42}}}`
	serverIn.Reset()
	clientOut.Reset()
	if shim.HandleInboundLine([]byte(approveCall), &serverIn, &clientOut) {
		t.Fatal("expected state mutation merge_request:approve to be blocked by workflow manifest")
	}

	var approveErrResp mcp.JSONRPCMessage
	if err := json.Unmarshal(clientOut.Bytes(), &approveErrResp); err != nil {
		t.Fatalf("failed parsing approve error: %v", err)
	}
	if approveErrResp.Error == nil || approveErrResp.Error.Code != mcp.ErrCodeScopeDenied {
		t.Fatalf("expected ErrCodeScopeDenied (-32002), got: %+v", approveErrResp.Error)
	}

	// Step 4: Authorized execution -> Outbound Finding Secret Scrubbing & JTI trace injection
	serverIn.Reset()
	clientOut.Reset()
	if !shim.HandleInboundLine([]byte(scanCall), &serverIn, &clientOut) {
		t.Fatalf("expected authorized scanCall to be permitted: %s", clientOut.String())
	}

	respObj := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"findings": []string{
				"GitLab token leaked: glpat-abcdef1234567890xyza",
				"GitHub token leaked: ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
				"Slack token leaked: xoxb-mock-token-sample-123456",
				"SSH Private Key: -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----",
			},
		},
	}
	rawDownstreamResponse, err := json.Marshal(respObj)
	if err != nil {
		t.Fatalf("failed marshaling downstream response: %v", err)
	}

	outbound := shim.HandleOutboundLine(rawDownstreamResponse)
	outboundStr := string(outbound)

	// Verify all raw secrets are scrubbed
	leakedPatterns := []string{
		"glpat-abcdef1234567890xyza",
		"ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
		"xoxb-mock-token-sample-123456",
		"BEGIN OPENSSH PRIVATE KEY",
	}
	for _, p := range leakedPatterns {
		if strings.Contains(outboundStr, p) {
			t.Fatalf("raw secret leaked in outbound response: %s (in: %s)", p, outboundStr)
		}
	}

	if !strings.Contains(outboundStr, "[REDACTED_SECRET]") {
		t.Fatalf("expected [REDACTED_SECRET] in sanitized output, got: %s", outboundStr)
	}

	t.Logf("outbound: %s", outboundStr)

	// Verify JTI trace correlation in _meta
	if !strings.Contains(outboundStr, tok.JTI) {
		t.Fatalf("expected correlation JTI %s in outbound response metadata: %s", tok.JTI, outboundStr)
	}

	// Step 5: Sub-minute JTI Revocation
	if err := revStore.RevokeWithReason(tok.JTI, time.Now().Add(24*time.Hour), "emergency tripwire revocation"); err != nil {
		t.Fatalf("RevokeWithReason failed: %v", err)
	}

	// Any subsequent tool call with the revoked token must fail closed
	clientOut.Reset()
	subsequentCall := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"security_scan","arguments":{}}}`
	if shim.HandleInboundLine([]byte(subsequentCall), &serverIn, &clientOut) {
		t.Fatal("expected tool call to be rejected after JTI revocation!")
	}

	var revokeErrResp mcp.JSONRPCMessage
	if err := json.Unmarshal(clientOut.Bytes(), &revokeErrResp); err != nil {
		t.Fatalf("failed parsing revoke error: %v", err)
	}
	if revokeErrResp.Error == nil || revokeErrResp.Error.Code != mcp.ErrCodePolicyViolation {
		t.Fatalf("expected ErrCodePolicyViolation (-32001) on revoked token, got: %+v", revokeErrResp.Error)
	}
}

func TestAgentPass_CLIEndToEndLifecycle(t *testing.T) {
	os.Setenv("CONJOINER_MOCK_BIOMETRIC", "approved")
	defer os.Unsetenv("CONJOINER_MOCK_BIOMETRIC")

	now := time.Now()
	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		t.Fatalf("failed getting broker keys: %v", err)
	}

	// Step 1: Issue Root Pass
	rootOpts := agentpass.IssueOptions{
		AgentID:         "agent:orchestrator",
		HumanSupervisor: "benskolmoski@bonjo.dev",
		Scope:           []string{"repo:read", "repo:write", "git:status", "git:commit"},
		Lifetime:        1 * time.Hour,
		TokenTTL:        30 * time.Second,
	}

	rootPass, rootSigned, err := agentpass.IssueRootPass(rootOpts, keys.PrivateKey, now)
	if err != nil {
		t.Fatalf("IssueRootPass failed: %v", err)
	}

	// Step 2: Attenuate Child Pass
	childOpts := agentpass.AttenuateOptions{
		RequestedScope: []string{"repo:read", "git:commit"},
		ChildAgentID:   "agent:worker:01",
		Lifetime:       30 * time.Minute,
	}

	childPass, childSigned, err := agentpass.AttenuatePass(rootPass, childOpts, keys.PrivateKey, now)
	if err != nil {
		t.Fatalf("AttenuatePass failed: %v", err)
	}

	// Step 3: Verify Child Pass
	verified, err := agentpass.Verify(childSigned, keys.PublicKey, now)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if verified.AgentID != "agent:worker:01" {
		t.Errorf("expected child agent ID agent:worker:01, got: %s", verified.AgentID)
	}
	if verified.DelegationDepth != 1 {
		t.Errorf("expected depth 1, got: %d", verified.DelegationDepth)
	}

	// Step 4: Mint 30s Tool Token for permitted action
	tok, signedTok, err := agentpass.MintToolToken(childPass, "git:commit", keys.PrivateKey, now)
	if err != nil {
		t.Fatalf("MintToolToken failed: %v", err)
	}

	parsedTok, err := token.ParseAndVerifyToken(signedTok, keys.PublicKey, now)
	if err != nil {
		t.Fatalf("ParseAndVerifyToken failed: %v", err)
	}
	if parsedTok.JTI != tok.JTI {
		t.Errorf("expected JTI %s, got %s", tok.JTI, parsedTok.JTI)
	}

	// Step 5: Privilege Escalation Attempt (Unpermitted action: "repo:write")
	_, _, err = agentpass.MintToolToken(childPass, "repo:write", keys.PrivateKey, now)
	if err == nil {
		t.Fatalf("expected out-of-scope tool action to fail, but succeeded")
	}

	_ = rootSigned
}

func TestLoadOrCreateBrokerKeyFile_FailClosedSymlinkPermsAndColdStartRace(t *testing.T) {
	// 1. Symlinked broker.mldsa87.key MUST fail closed without clobbering victim
	symDir := t.TempDir()
	victim := filepath.Join(symDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("KEEP-ME"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(symDir, "broker.mldsa87.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateBrokerKeyFile(symDir); err == nil {
		t.Fatal("expected symlinked broker.mldsa87.key to fail closed")
	}
	gotVictim, err := os.ReadFile(victim)
	if err != nil || string(gotVictim) != "KEEP-ME" {
		t.Fatalf("victim file was modified through symlink: %q err=%v", string(gotVictim), err)
	}

	// 2. Existing 0644 broker.mldsa87.key MUST fail closed without truncating/overwriting
	permDir := t.TempDir()
	badKey := filepath.Join(permDir, "broker.mldsa87.key")
	if err := os.WriteFile(badKey, bytes.Repeat([]byte("X"), token.MLDSA87SeedSize), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateBrokerKeyFile(permDir); err == nil {
		t.Fatal("expected 0644 broker.mldsa87.key to fail closed")
	}

	// 3. N=8 concurrent cold-start calls MUST converge on the exact same ML-DSA-87 broker key
	raceDir := t.TempDir()
	const workers = 8
	var wg sync.WaitGroup
	pubs := make([][]byte, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ks, kerr := loadOrCreateBrokerKeyFile(raceDir)
			if kerr != nil {
				errs[idx] = kerr
				return
			}
			pubs[idx] = ks.PublicKey.Bytes()
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed cold-start broker key load: %v", i, errs[i])
		}
		if !bytes.Equal(pubs[i], pubs[0]) {
			t.Fatalf("worker %d observed divergent ML-DSA-87 broker public key during N=8 cold start", i)
		}
	}
}

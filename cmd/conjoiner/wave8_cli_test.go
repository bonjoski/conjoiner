package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/conjoiner/pkg/ledger"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

func TestConjoinerWave8_HelpDoctorCompletionAndStrictMandate(t *testing.T) {
	// 1. Subcommand --help STDOUT exit 0 for new commands.
	for _, args := range [][]string{
		{"doctor", "--help"},
		{"ledger", "--help"},
		{"ledger", "verify", "--help"},
		{"completion", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runCLI(args, strings.NewReader(""), &stdout, &stderr); code != ux.ExitOK || stderr.Len() != 0 || stdout.Len() == 0 {
			t.Fatalf("%v failed: code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}

	// 2. CONJOINER_RUNTIME_DIR isolation + doctor --fix repairs 0755 -> 0700 and emits READY.
	tmp := t.TempDir()
	rtDir := filepath.Join(tmp, "rt")
	t.Setenv("CONJOINER_RUNTIME_DIR", rtDir)
	t.Setenv("CONJOINER_SESSION_ID", "sess-wave8-w1")

	if err := os.MkdirAll(rtDir, 0755); err != nil {
		t.Fatal(err)
	}
	var docOut, docErr bytes.Buffer
	if code := runCLI([]string{"doctor", "--fix", "--json"}, strings.NewReader(""), &docOut, &docErr); code != ux.ExitOK {
		t.Fatalf("doctor --fix failed: code=%d err=%q", code, docErr.String())
	}
	info, err := os.Lstat(rtDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("expected doctor --fix to enforce 0700 mode on runtime dir, got %04o", info.Mode().Perm())
	}

	// 3. mandate compile --ai fails closed without --ceiling by default.
	var mOut, mErr bytes.Buffer
	code := runCLI([]string{"mandate", "compile", "--ai", "--json", "read files in ./src"}, strings.NewReader(""), &mOut, &mErr)
	if code != ux.ExitUsageErr || !strings.Contains(mErr.String(), "CONJOINER_MANDATE_CEILING_REQUIRED") {
		t.Fatalf("expected CONJOINER_MANDATE_CEILING_REQUIRED, got code=%d err=%q", code, mErr.String())
	}

	// Strict mode blocks --allow-unbounded-ceiling.
	t.Setenv("CONJOINER_STRICT_MODE", "1")
	var msOut, msErr bytes.Buffer
	code = runCLI([]string{"mandate", "compile", "--ai", "--allow-unbounded-ceiling", "--json", "read files in ./src"}, strings.NewReader(""), &msOut, &msErr)
	if code != ux.ExitUsageErr {
		t.Fatalf("expected CONJOINER_STRICT_MODE=1 to reject --allow-unbounded-ceiling, got %d err=%q", code, msErr.String())
	}

	// Explicit --ceiling succeeds even under CONJOINER_STRICT_MODE=1.
	var mcOut, mcErr bytes.Buffer
	code = runCLI([]string{"mandate", "compile", "--ai", "--ceiling", "fs:read:./src", "--json", "read files in ./src"}, strings.NewReader(""), &mcOut, &mcErr)
	if code != ux.ExitOK {
		t.Fatalf("mandate compile --ai --ceiling failed: %d err=%q", code, mcErr.String())
	}

	// 4. Completion scripts.
	for _, sh := range []string{"bash", "zsh", "fish"} {
		var cOut, cErr bytes.Buffer
		if code := runCLI([]string{"completion", sh}, strings.NewReader(""), &cOut, &cErr); code != ux.ExitOK || cOut.Len() == 0 {
			t.Fatalf("completion %s failed: %d %q", sh, code, cErr.String())
		}
	}
}

func TestConjoinerWave8_StdinPipingDryRunRawAndLedgerVerify(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CONJOINER_RUNTIME_DIR", filepath.Join(tmp, "rt"))
	t.Setenv("CONJOINER_REVOCATIONS_FILE", filepath.Join(tmp, "rt", "revocations.json"))
	t.Setenv("CONJOINER_SESSION_ID", "sess-wave8-w2")

	// 1. Issue AgentPass, mint raw token via stdin '-', and test gate exec --dry-run + --audit-log.
	var apOut, apErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "issue", "--scope", "tool:exec:echo:print,fs:read:./src", "--ttl", "10m", "--json"}, strings.NewReader(""), &apOut, &apErr); code != ux.ExitOK {
		t.Fatalf("agentpass issue failed: %d err=%q", code, apErr.String())
	}

	var rawOut, rawErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "mint-token", "--pass", "-", "--action", "tool:exec:echo:print", "-q"}, bytes.NewReader(apOut.Bytes()), &rawOut, &rawErr); code != ux.ExitOK {
		t.Fatalf("mint-token --pass - -q failed: %d err=%q", code, rawErr.String())
	}
	rawTok := strings.TrimSpace(rawOut.String())
	if rawTok == "" || strings.HasPrefix(rawTok, "{") {
		t.Fatalf("expected bare token from -q/--raw, got %q", rawTok)
	}

	var mintDryOut, mintDryErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "mint-token", "--pass", "-", "--action", "tool:exec:echo:print", "--dry-run"}, bytes.NewReader(apOut.Bytes()), &mintDryOut, &mintDryErr); code != ux.ExitOK || !strings.Contains(mintDryOut.String(), `"dry_run": true`) {
		t.Fatalf("mint-token --dry-run failed: code=%d out=%q err=%q", code, mintDryOut.String(), mintDryErr.String())
	}

	auditPath := filepath.Join(tmp, "gate-audit.jsonl")
	var gateOut, gateErr bytes.Buffer
	if code := runCLI([]string{"gate", "exec", "--pass", "-", "--tool", "echo", "--action", "print", "--dry-run", "--audit-log", auditPath}, bytes.NewReader(apOut.Bytes()), &gateOut, &gateErr); code != ux.ExitOK || !strings.Contains(gateOut.String(), `"dry_run": true`) {
		t.Fatalf("gate exec --dry-run failed: code=%d out=%q err=%q", code, gateOut.String(), gateErr.String())
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(auditData), `"dry_run":true`) {
		t.Fatalf("expected audit log entry, got err=%v data=%q", err, string(auditData))
	}

	// 2. Verify signed WAL offline via `conjoiner ledger verify`, then tamper and confirm exit 10.
	keys, err := getOrGenerateBrokerKeys()
	if err != nil {
		t.Fatal(err)
	}
	walDir := filepath.Join(tmp, "wal")
	eng, err := ledger.NewEngine(ledger.Config{BaseDir: walDir, PrivateKey: keys.PrivateKey, SyncWrites: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Record(context.Background(), ledger.IntentRecord{
		SessionID:     "sess-wal",
		AgentIdentity: "agent-1",
		ToolName:      "echo",
		Action:        "hello",
		Verdict:       ledger.VerdictAllow,
	}); err != nil {
		t.Fatal(err)
	}
	_ = eng.Close()

	walFile := filepath.Join(walDir, "sess-wal.wal")
	pubB64 := base64.StdEncoding.EncodeToString(keys.PublicKey.Bytes())

	var lOut, lErr bytes.Buffer
	if code := runCLI([]string{"ledger", "verify", "--file", walFile, "--pubkey", pubB64, "--json"}, strings.NewReader(""), &lOut, &lErr); code != ux.ExitOK || !strings.Contains(lOut.String(), `"verified":true`) {
		t.Fatalf("ledger verify failed: code=%d out=%q err=%q", code, lOut.String(), lErr.String())
	}

	// Tamper WAL receipt -> must fail closed with exit 10 (ExitPolicyDeny).
	walBytes, err := os.ReadFile(walFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(walBytes, []byte("agent-1"), []byte("pwnd!-1"), 1)
	if bytes.Equal(tampered, walBytes) {
		t.Fatal("test setup error: failed to mutate WAL receipt")
	}
	if err := os.WriteFile(walFile, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	var ltOut, ltErr bytes.Buffer
	if code := runCLI([]string{"ledger", "verify", "--file", walFile, "--pubkey", pubB64, "--json"}, strings.NewReader(""), &ltOut, &ltErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected exit 10 on tampered WAL, got %d out=%q err=%q", code, ltOut.String(), ltErr.String())
	}

	// Empty WAL must fail closed with ExitPolicyDeny (10).
	emptyWal := filepath.Join(tmp, "empty.wal")
	if err := os.WriteFile(emptyWal, []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	var ewOut, ewErr bytes.Buffer
	if code := runCLI([]string{"ledger", "verify", "--file", emptyWal, "--pubkey", pubB64, "--json"}, strings.NewReader(""), &ewOut, &ewErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected exit 10 on empty WAL, got %d out=%q err=%q", code, ewOut.String(), ewErr.String())
	}
}

func TestConjoinerWave8_Round2SecurityFixes(t *testing.T) {
	// 1. Read-only verify never materializes broker.mldsa87.key in an uninitialized runtime dir.
	emptyRT := filepath.Join(t.TempDir(), "uninit-rt")
	t.Setenv("CONJOINER_RUNTIME_DIR", emptyRT)
	t.Setenv("CONJOINER_REVOCATIONS_FILE", filepath.Join(emptyRT, "revocations.json"))
	t.Setenv("CONJOINER_SESSION_ID", "sess-a")

	var tvOut, tvErr bytes.Buffer
	if code := runCLI([]string{"token", "verify", "--token", "a.b.c", "--json"}, strings.NewReader(""), &tvOut, &tvErr); code == ux.ExitOK {
		t.Fatal("expected verify to fail on uninitialized runtime dir")
	}
	if _, err := os.Lstat(filepath.Join(emptyRT, "broker.mldsa87.key")); !os.IsNotExist(err) {
		t.Fatalf("read-only token verify created broker key: err=%v", err)
	}

	// 2. Session-bound token cannot verify under a different CONJOINER_SESSION_ID.
	rt := filepath.Join(t.TempDir(), "rt")
	t.Setenv("CONJOINER_RUNTIME_DIR", rt)
	t.Setenv("CONJOINER_REVOCATIONS_FILE", filepath.Join(rt, "revocations.json"))
	t.Setenv("CONJOINER_SESSION_ID", "sess-owner")

	var issueOut, issueErr bytes.Buffer
	if code := runCLI([]string{"token", "issue", "--scope", "tool:exec:echo:hello", "--json"}, strings.NewReader(""), &issueOut, &issueErr); code != ux.ExitOK {
		t.Fatalf("token issue failed: %d %q", code, issueErr.String())
	}

	// gate exec --dry-run --token <jwt> without --dpop must fail closed through Gateway.Execute.
	var dryNoDPoPOut, dryNoDPoPErr bytes.Buffer
	if code := runCLI([]string{"gate", "exec", "--token", "-", "--tool", "echo", "--action", "hello", "--dry-run"}, bytes.NewReader(issueOut.Bytes()), &dryNoDPoPOut, &dryNoDPoPErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected gate exec --dry-run without --dpop to exit 10, got %d err=%q", code, dryNoDPoPErr.String())
	}

	// Issue an owner AgentPass before switching CONJOINER_SESSION_ID.
	var apIssueOut, apIssueErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "issue", "--scope", "tool:exec:echo:print", "--ttl", "5m", "--json"}, strings.NewReader(""), &apIssueOut, &apIssueErr); code != ux.ExitOK {
		t.Fatalf("agentpass issue failed: %d %q", code, apIssueErr.String())
	}

	// Switching CONJOINER_SESSION_ID rejects token bound to sess-owner across verify, attenuate, mcp shim, and agentpass paths.
	t.Setenv("CONJOINER_SESSION_ID", "sess-other")
	var crossOut, crossErr bytes.Buffer
	if code := runCLI([]string{"token", "verify", "--token", "-", "--json"}, bytes.NewReader(issueOut.Bytes()), &crossOut, &crossErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session token verify to exit 10, got %d err=%q", code, crossErr.String())
	}
	var attOut, attErr bytes.Buffer
	if code := runCLI([]string{"token", "attenuate", "--parent", issueOut.String(), "--requested-scope", "tool:exec:echo:print", "--json"}, strings.NewReader(""), &attOut, &attErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session token attenuate to exit 10, got %d err=%q", code, attErr.String())
	}
	var shimOut, shimErr bytes.Buffer
	if code := runCLI([]string{"mcp", "shim", "--token", issueOut.String(), "--", "echo", "ok"}, strings.NewReader(""), &shimOut, &shimErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session mcp shim to exit 10, got %d err=%q", code, shimErr.String())
	}
	var apVOut, apVErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "verify", "--pass", "-", "--json"}, bytes.NewReader(apIssueOut.Bytes()), &apVOut, &apVErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session agentpass verify to exit 10, got %d err=%q", code, apVErr.String())
	}
	var apAOut, apAErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "attenuate", "--parent", "-", "--requested-scope", "tool:exec:echo:print", "--json"}, bytes.NewReader(apIssueOut.Bytes()), &apAOut, &apAErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session agentpass attenuate to exit 10, got %d err=%q", code, apAErr.String())
	}
	var apMOut, apMErr bytes.Buffer
	if code := runCLI([]string{"agentpass", "mint-token", "--pass", "-", "--action", "tool:exec:echo:print", "--json"}, bytes.NewReader(apIssueOut.Bytes()), &apMOut, &apMErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session agentpass mint-token to exit 10, got %d err=%q", code, apMErr.String())
	}
	var gpOut, gpErr bytes.Buffer
	if code := runCLI([]string{"gate", "exec", "--pass", "-", "--tool", "echo", "--action", "print", "--dry-run"}, bytes.NewReader(apIssueOut.Bytes()), &gpOut, &gpErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected cross-session gate exec --pass to exit 10, got %d err=%q", code, gpErr.String())
	}

	// 3. status --all-sessions=false accepted cleanly.
	var stOut, stErr bytes.Buffer
	if code := runCLI([]string{"status", "--all-sessions=false", "--json"}, strings.NewReader(""), &stOut, &stErr); code != ux.ExitOK {
		t.Fatalf("status --all-sessions=false failed: %d %q", code, stErr.String())
	}

	// 4. doctor detects insecure 0644 revocations.json when !fix, repairs to 0600 when --fix, and corrupt revocations fails closed.
	revFile := filepath.Join(rt, "revocations.json")
	if err := os.WriteFile(revFile, []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}
	var dFailOut, dFailErr bytes.Buffer
	if code := runCLI([]string{"doctor", "--json"}, strings.NewReader(""), &dFailOut, &dFailErr); code == ux.ExitOK {
		t.Fatalf("expected doctor without --fix to flag 0644 revocations.json, got OK: %q", dFailOut.String())
	}
	var dFixOut, dFixErr bytes.Buffer
	if code := runCLI([]string{"doctor", "--fix", "--json"}, strings.NewReader(""), &dFixOut, &dFixErr); code != ux.ExitOK {
		t.Fatalf("expected doctor --fix to repair 0644 revocations.json, got %d out=%q err=%q", code, dFixOut.String(), dFixErr.String())
	}
	if err := os.WriteFile(revFile, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	var badOut, badErr bytes.Buffer
	if code := runCLI([]string{"token", "issue", "--scope", "fs:read:./src"}, strings.NewReader(""), &badOut, &badErr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected corrupt revocations.json to fail closed with exit 10, got %d err=%q", code, badErr.String())
	}
}

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPresence_MockLockStateEvaluation(t *testing.T) {
	checker := NewDefaultPresenceChecker()

	// 1. Locked mock state
	t.Setenv("MOCK_LOCK_STATE", "locked")
	err := checker.CheckPresence(context.Background())
	if err == nil {
		t.Fatal("expected presence failure for MOCK_LOCK_STATE=locked")
	}
	if !errors.Is(err, ErrPresenceFailed) {
		t.Fatalf("expected ErrPresenceFailed, got: %v", err)
	}

	// 2. Sleeping mock state
	t.Setenv("MOCK_LOCK_STATE", "sleeping")
	err = checker.CheckPresence(context.Background())
	if err == nil || !errors.Is(err, ErrPresenceFailed) {
		t.Fatalf("expected ErrPresenceFailed for sleeping state, got: %v", err)
	}

	// 3. Lid closed mock state
	t.Setenv("MOCK_LOCK_STATE", "lid_closed")
	err = checker.CheckPresence(context.Background())
	if err == nil || !errors.Is(err, ErrPresenceFailed) {
		t.Fatalf("expected ErrPresenceFailed for lid_closed state, got: %v", err)
	}

	// 4. Unlocked / active mock state
	t.Setenv("MOCK_LOCK_STATE", "unlocked")
	err = checker.CheckPresence(context.Background())
	if err != nil {
		t.Fatalf("expected presence success for MOCK_LOCK_STATE=unlocked, got: %v", err)
	}

	// 5. Present mock state
	t.Setenv("MOCK_LOCK_STATE", "present")
	err = checker.CheckPresence(context.Background())
	if err != nil {
		t.Fatalf("expected presence success for MOCK_LOCK_STATE=present, got: %v", err)
	}
}

func TestPresence_AuditLogRecording(t *testing.T) {
	tmpDir := t.TempDir()
	auditLogPath := filepath.Join(tmpDir, "audit.log")

	testErr := errors.New("workstation screen locked")
	LogPresenceRejection(auditLogPath, "slack_get_channel_history", "sess_test_123", testErr)

	data, err := os.ReadFile(auditLogPath)
	if err != nil {
		t.Fatalf("failed reading audit log: %v", err)
	}

	var entry AuditLogEntry
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatalf("failed unmarshaling audit log entry: %v", err)
	}

	if entry.Event != "ZERO_BACKGROUND_AUTHORITY_BLOCKED" {
		t.Errorf("expected event ZERO_BACKGROUND_AUTHORITY_BLOCKED, got %s", entry.Event)
	}
	if entry.Tool != "slack_get_channel_history" {
		t.Errorf("expected tool slack_get_channel_history, got %s", entry.Tool)
	}
	if entry.SessionID != "sess_test_123" {
		t.Errorf("expected session sess_test_123, got %s", entry.SessionID)
	}
	if entry.Error != "Zero-Background-Authority: User presence failed / locked" {
		t.Errorf("expected standard error string, got %s", entry.Error)
	}
	if !strings.Contains(entry.Reason, "workstation screen locked") {
		t.Errorf("expected reason to contain 'workstation screen locked', got %s", entry.Reason)
	}
}

func TestShim_HardwarePresenceGating(t *testing.T) {
	tmpDir := t.TempDir()
	auditLogPath := filepath.Join(tmpDir, "conjoiner_audit.log")

	cfg := Config{
		TargetCommand:           "/bin/cat",
		AllowedScopes:           []string{"tool:exec:slack_get_channel_history"},
		RequireHardwarePresence: true,
		AuditLogPath:            auditLogPath,
	}

	shim, err := NewTransportShim(cfg)
	if err != nil {
		t.Fatalf("failed initializing shim: %v", err)
	}

	// 1. When locked: tools/call must fail closed with -32001
	t.Setenv("MOCK_LOCK_STATE", "locked")

	var serverIn bytes.Buffer
	var clientOut bytes.Buffer
	callMsg := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"slack_get_channel_history","arguments":{}}}`

	forwarded := shim.handleInboundLine([]byte(callMsg), &serverIn, &clientOut)
	if forwarded {
		t.Fatal("expected tools/call to be blocked when presence check fails")
	}

	var resp JSONRPCMessage
	if err := json.Unmarshal(clientOut.Bytes(), &resp); err != nil {
		t.Fatalf("failed unmarshaling error response: %v", err)
	}

	if resp.Error == nil {
		t.Fatal("expected JSON-RPC error, got nil")
	}
	if resp.Error.Code != -32001 {
		t.Fatalf("expected error code -32001, got %d", resp.Error.Code)
	}
	if resp.Error.Message != "Zero-Background-Authority: User presence failed / locked" {
		t.Fatalf("expected exact error message 'Zero-Background-Authority: User presence failed / locked', got %q", resp.Error.Message)
	}

	// Verify forensic entry in audit log
	auditData, err := os.ReadFile(auditLogPath)
	if err != nil {
		t.Fatalf("failed reading audit log: %v", err)
	}
	if !strings.Contains(string(auditData), "ZERO_BACKGROUND_AUTHORITY_BLOCKED") {
		t.Fatalf("expected audit log to record rejection, got: %s", string(auditData))
	}

	// 2. When unlocked: tools/call passes presence gate
	t.Setenv("MOCK_LOCK_STATE", "unlocked")
	serverIn.Reset()
	clientOut.Reset()

	forwarded = shim.handleInboundLine([]byte(callMsg), &serverIn, &clientOut)
	if !forwarded {
		t.Fatalf("expected tools/call to be forwarded when user presence is active: %s", clientOut.String())
	}
}

func TestPresence_MacCmdContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	closed, err := isMacLidClosed(ctx)
	if closed || !errors.Is(err, context.Canceled) {
		t.Errorf("expected isMacLidClosed=(false, context.Canceled), got (%v, %v)", closed, err)
	}
	if isMacConsoleActive(ctx) {
		t.Errorf("expected isMacConsoleActive=false on canceled context")
	}

	_, err = runMacPresenceCmd(ctx, defaultMacPresenceCmdTimeout, defaultMacPresenceCmdWaitDelay, "echo", "ok")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestPresence_MacCmdTimeoutReapsProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	t.Run("SIGTERM_reap", func(t *testing.T) {
		binDir := t.TempDir()
		slowScript := filepath.Join(binDir, "slow-probe")
		if err := os.WriteFile(slowScript, []byte("#!/bin/sh\nexec /bin/sleep 10\n"), 0o755); err != nil {
			t.Fatalf("write slow script: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := runMacPresenceCmd(ctx, defaultMacPresenceCmdTimeout, defaultMacPresenceCmdWaitDelay, slowScript)
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > 2*time.Second {
			t.Errorf("expected timed-out command to be reaped by SIGTERM before WaitDelay, took %v", elapsed)
		}
	})

	t.Run("WaitDelay_reap_on_ignored_SIGTERM", func(t *testing.T) {
		binDir := t.TempDir()
		trapScript := filepath.Join(binDir, "trap-probe")
		if err := os.WriteFile(trapScript, []byte("#!/bin/sh\ntrap '' TERM\nexec /bin/sleep 10\n"), 0o755); err != nil {
			t.Fatalf("write trap script: %v", err)
		}

		start := time.Now()
		_, err := runMacPresenceCmd(context.Background(), 50*time.Millisecond, 150*time.Millisecond, trapScript)
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > 2*time.Second {
			t.Errorf("expected WaitDelay to reap SIGTERM-ignoring process promptly, took %v", elapsed)
		}
	})
}

func TestPresence_MacConsoleActiveFailsClosedOnProbeTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	binDir := t.TempDir()
	fakeStat := filepath.Join(binDir, "stat")
	if err := os.WriteFile(fakeStat, []byte("#!/bin/sh\nexec /bin/sleep 10\n"), 0o755); err != nil {
		t.Fatalf("write fake stat: %v", err)
	}

	if isMacConsoleActiveWith(context.Background(), fakeStat, 50*time.Millisecond, defaultMacPresenceCmdWaitDelay) {
		t.Errorf("expected isMacConsoleActiveWith=false (fail-closed) when probe times out")
	}
}

func TestPresence_MacLidClosedFailsClosedOnProbeTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	binDir := t.TempDir()
	fakeIOReg := filepath.Join(binDir, "ioreg")
	if err := os.WriteFile(fakeIOReg, []byte("#!/bin/sh\nexec /bin/sleep 10\n"), 0o755); err != nil {
		t.Fatalf("write fake ioreg: %v", err)
	}

	closed, err := isMacLidClosedWith(context.Background(), fakeIOReg, 50*time.Millisecond, defaultMacPresenceCmdWaitDelay)
	if closed || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected (false, context.DeadlineExceeded), got (%v, %v)", closed, err)
	}
}

func TestPresence_MacConsoleActiveFailsClosedOnMissingProbe(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "nonexistent-stat")
	if isMacConsoleActiveWith(context.Background(), missingPath, defaultMacPresenceCmdTimeout, defaultMacPresenceCmdWaitDelay) {
		t.Errorf("expected isMacConsoleActiveWith=false (fail-closed) when probe binary is missing")
	}
}

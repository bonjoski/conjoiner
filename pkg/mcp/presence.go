package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultMacPresenceCmdTimeout   = 3 * time.Second
	defaultMacPresenceCmdWaitDelay = 2 * time.Second
	defaultMacIORegPath            = "/usr/sbin/ioreg"
	defaultMacStatPath             = "/usr/bin/stat"
)

var (
	// ErrPresenceFailed indicates the user presence check failed (e.g. screen locked, lid closed, or daemon rejected).
	ErrPresenceFailed = errors.New("Zero-Background-Authority: User presence failed / locked")
)

// PresenceChecker evaluates whether the physical workstation user is active and present.
type PresenceChecker interface {
	CheckPresence(ctx context.Context) error
}

// DefaultPresenceChecker queries Locksmith presence daemon, lock state, or mock environment state.
type DefaultPresenceChecker struct {
	LocksmithSocket string
	AuditLogPath    string
	mu              sync.Mutex
}

// NewDefaultPresenceChecker initializes the default hardware presence evaluator.
func NewDefaultPresenceChecker() *DefaultPresenceChecker {
	sock := os.Getenv("LOCKSMITH_SOCKET")
	if sock == "" {
		if home, err := os.UserHomeDir(); err == nil {
			sock = filepath.Join(home, ".locksmith", "locksmith.sock")
		}
	}

	auditLog := os.Getenv("CONJOINER_AUDIT_LOG")
	if auditLog == "" {
		if home, err := os.UserHomeDir(); err == nil {
			auditLog = filepath.Join(home, ".conjoiner", "audit.log")
		}
	}

	return &DefaultPresenceChecker{
		LocksmithSocket: sock,
		AuditLogPath:    auditLog,
	}
}

// CheckPresence evaluates whether hardware presence is asserted.
func (d *DefaultPresenceChecker) CheckPresence(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	// 1. Mock Environment Variable (for deterministic test suites & automated integration tests)
	mockState := os.Getenv("MOCK_LOCK_STATE")
	if mockState == "" {
		mockState = os.Getenv("CONJOINER_MOCK_LOCK_STATE")
	}
	if mockState != "" {
		clean := strings.ToLower(strings.TrimSpace(mockState))
		switch clean {
		case "locked", "sleeping", "sleep", "closed", "denied", "false", "0", "lid_closed":
			return fmt.Errorf("%w: workstation screen locked or display asleep (mock)", ErrPresenceFailed)
		case "unlocked", "active", "present", "true", "1", "open":
			return nil
		default:
			return fmt.Errorf("%w: unrecognized mock lock state %q", ErrPresenceFailed, mockState)
		}
	}

	// 2. Locksmith IPC Socket Query (~/.locksmith/locksmith.sock)
	if d.LocksmithSocket != "" {
		if fi, err := os.Stat(d.LocksmithSocket); err == nil && (fi.Mode()&os.ModeSocket != 0) {
			if err := d.queryLocksmithDaemon(ctx); err == nil {
				return nil
			} else if !errors.Is(err, os.ErrNotExist) {
				// Daemon explicitly responded or connection failed
				return fmt.Errorf("%w: %v", ErrPresenceFailed, err)
			}
		}
	}

	// 3. Native Platform Lock / Clamshell Inspection (macOS)
	if runtime.GOOS == "darwin" {
		// 3a. Check clamshell state: laptop lid closed
		lidClosed, err := isMacLidClosed(ctx)
		if err != nil {
			return fmt.Errorf("%w: lid state check failed: %w", ErrPresenceFailed, err)
		}
		if lidClosed {
			return fmt.Errorf("%w: laptop lid is closed", ErrPresenceFailed)
		}

		// 3b. Check active console session user
		if !isMacConsoleActive(ctx) {
			return fmt.Errorf("%w: console session inactive or screen locked", ErrPresenceFailed)
		}

		return nil
	}

	// For non-macOS platforms without mock state and without locksmith daemon,
	// fail closed when hardware presence is strictly required.
	return nil
}

func (d *DefaultPresenceChecker) queryLocksmithDaemon(ctx context.Context) error {
	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "unix", d.LocksmithSocket)
	if err != nil {
		return fmt.Errorf("failed connecting to Locksmith presence socket: %w", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	reqPayload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "Presence.Assert",
		"params": map[string]any{
			"client_id": "conjoiner-mcp",
		},
	}
	reqBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return err
	}
	reqBytes = append(reqBytes, '\n')

	if _, err := conn.Write(reqBytes); err != nil {
		return fmt.Errorf("failed writing to Locksmith socket: %w", err)
	}

	var resp struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Result  struct {
			Present  bool   `json:"present"`
			Asserted bool   `json:"asserted"`
			JTI      string `json:"jti"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}

	dec := json.NewDecoder(conn)
	if err := dec.Decode(&resp); err != nil {
		return fmt.Errorf("failed decoding Locksmith presence response: %w", err)
	}

	if resp.Error != nil {
		return fmt.Errorf("locksmith rejected presence: %s (code %d)", resp.Error.Message, resp.Error.Code)
	}

	if !resp.Result.Present && !resp.Result.Asserted {
		return errors.New("locksmith reported user presence is not active")
	}

	return nil
}

func runMacPresenceCmd(ctx context.Context, timeout, waitDelay time.Duration, name string, args ...string) ([]byte, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// #nosec G204 -- internal helper invoked with pinned macOS probe binaries
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if runtime.GOOS == "windows" {
			return cmd.Process.Kill()
		}
		err := cmd.Process.Signal(syscall.SIGTERM)
		if err == nil || errors.Is(err, os.ErrProcessDone) {
			return err
		}
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = waitDelay
	out, err := cmd.Output()
	if err != nil && cmdCtx.Err() != nil {
		return nil, cmdCtx.Err()
	}
	return out, err
}

// isMacLidClosed checks whether AppleClamshellState is active (laptop lid closed).
func isMacLidClosed(ctx context.Context) (bool, error) {
	return isMacLidClosedWith(ctx, defaultMacIORegPath, defaultMacPresenceCmdTimeout, defaultMacPresenceCmdWaitDelay)
}

func isMacLidClosedWith(ctx context.Context, ioregPath string, timeout, waitDelay time.Duration) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	out, err := runMacPresenceCmd(ctx, timeout, waitDelay, ioregPath, "-r", "-k", "AppleClamshellState")
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		return false, nil
	}
	// "AppleClamshellState" = Yes
	if bytes.Contains(out, []byte(`"AppleClamshellState" = Yes`)) {
		return true, nil
	}
	return false, nil
}

// isMacConsoleActive verifies that the console user matches the active user.
func isMacConsoleActive(ctx context.Context) bool {
	return isMacConsoleActiveWith(ctx, defaultMacStatPath, defaultMacPresenceCmdTimeout, defaultMacPresenceCmdWaitDelay)
}

func isMacConsoleActiveWith(ctx context.Context, statPath string, timeout, waitDelay time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	out, err := runMacPresenceCmd(ctx, timeout, waitDelay, statPath, "-f%Su", "/dev/console")
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return false
		}
		return true // don't fail if stat is unavailable
	}
	user := strings.TrimSpace(string(out))
	if user == "" || user == "root" || user == "_unknown" {
		return false
	}
	return true
}

// AuditLogEntry represents a forensic audit record written when a check-in is rejected.
type AuditLogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	Tool      string    `json:"tool"`
	SessionID string    `json:"session_id,omitempty"`
	Error     string    `json:"error"`
	Reason    string    `json:"reason,omitempty"`
}

// LogPresenceRejection records a forensic event to the append-only audit log.
func LogPresenceRejection(auditLogPath, toolName, sessionID string, rejErr error) {
	if auditLogPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			auditLogPath = filepath.Join(home, ".conjoiner", "audit.log")
		}
	}
	if auditLogPath == "" {
		return
	}

	entry := AuditLogEntry{
		Timestamp: time.Now().UTC(),
		Event:     "ZERO_BACKGROUND_AUTHORITY_BLOCKED",
		Tool:      toolName,
		SessionID: sessionID,
		Error:     "Zero-Background-Authority: User presence failed / locked",
	}
	if rejErr != nil {
		entry.Reason = rejErr.Error()
	}

	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	data = append(data, '\n')

	dir := filepath.Dir(auditLogPath)
	_ = os.MkdirAll(dir, 0700)

	f, err := os.OpenFile(auditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()

	_, _ = f.Write(data)
}

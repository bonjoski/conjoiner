package mcp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/bonjoski/conjoiner/pkg/ledger"
)

var sensitiveEnvPrefixes = []string{
	"AIRLOCK_CANARY_",
	"CONJOINER_",
	"AWS_",
	"AZURE_",
	"GOOGLE_",
	"GCP_",
	"GITHUB_",
	"GH_",
	"GITLAB_",
	"OPENAI_",
	"ANTHROPIC_",
	"GEMINI_",
	"SLACK_",
	"STRIPE_",
	"NPM_",
	"PYPI_",
	"DOCKER_",
	"KUBE",
	"VAULT_",
	"SSH_",
	"GPG_",
	"LD_",
	"DYLD_",
	"DATABASE_",
	"PGPASSWORD",
	"MYSQL_",
	"REDIS_",
	"MONGO",
}

var sensitiveEnvSubstrings = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"PRIVATE_KEY",
	"API_KEY",
	"APIKEY",
	"CREDENTIAL",
}

// SanitizeChildEnv strips broker signing keys, cloud credentials, and dynamic linker variables
// before spawning a downstream MCP child process. Always returns a non-nil slice so exec.Cmd
// never falls back to inheriting os.Environ().
func SanitizeChildEnv(environ []string) []string {
	clean := make([]string, 0, len(environ))
	for _, entry := range environ {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		keyUpper := strings.ToUpper(entry[:eq])
		blocked := false
		for _, prefix := range sensitiveEnvPrefixes {
			if strings.HasPrefix(keyUpper, prefix) {
				blocked = true
				break
			}
		}
		if !blocked {
			for _, sub := range sensitiveEnvSubstrings {
				if strings.Contains(keyUpper, sub) {
					blocked = true
					break
				}
			}
		}
		if !blocked {
			clean = append(clean, entry)
		}
	}
	return clean
}

func isMCPToolAllowlisted(toolName string, allowed []string) bool {
	if toolName == "" {
		return false
	}
	for _, entry := range allowed {
		if toolName == entry {
			return true
		}
	}
	return false
}

func setEnvVar(env []string, key, value string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func (s *TransportShim) buildChildEnv(ctx context.Context, environ []string) []string {
	clean := SanitizeChildEnv(environ)
	sessID := s.resolveSessionID()
	if sessID != "" {
		clean = setEnvVar(clean, "FABRIAL_SESSION_ID", sessID)
	}

	sirID := s.LastSIRID()
	if sirID == "" && s.ledger != nil {
		sessionForSIR := sessID
		if sessionForSIR == "" {
			sessionForSIR = "default"
		}
		agentID := "mcp-shim"
		if s.verifiedToken != nil && s.verifiedToken.Subject != "" {
			agentID = s.verifiedToken.Subject
		}
		rec, err := s.ledger.Record(ctx, ledger.IntentRecord{
			SessionID:     sessionForSIR,
			AgentIdentity: agentID,
			ToolName:      "mcp-shim:session",
			Action:        "session/start",
			Resource:      s.cfg.TargetCommand,
			Verdict:       ledger.VerdictAllow,
		})
		if err == nil && rec != nil {
			sirID = FormatBLPRReceiptID(rec.ReceiptID)
			s.pendingMu.Lock()
			s.lastSIRID = sirID
			s.pendingMu.Unlock()
		}
	}
	if sirID != "" {
		clean = setEnvVar(clean, "CONJOINER_SIR_ID", sirID)
	}
	return clean
}

// Run executes the target command subprocess and transparently pipes stdin/stdout through security filters.
func (s *TransportShim) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, clientErr io.Writer) error {
	s.ctxMu.Lock()
	s.nextRunID++
	runID := s.nextRunID
	s.activeRuns = append(s.activeRuns, activeRunEntry{id: runID, ctx: ctx})
	s.runCtx = ctx
	s.ctxMu.Unlock()
	defer func() {
		s.ctxMu.Lock()
		for i, entry := range s.activeRuns {
			if entry.id == runID {
				s.activeRuns = append(s.activeRuns[:i], s.activeRuns[i+1:]...)
				break
			}
		}
		if len(s.activeRuns) > 0 {
			s.runCtx = s.activeRuns[len(s.activeRuns)-1].ctx
		} else {
			s.runCtx = nil
		}
		s.ctxMu.Unlock()
	}()

	//nolint:gosec // TargetCommand and TargetArgs are explicitly configured by the local operator/CLI.
	cmd := exec.CommandContext(ctx, s.cfg.TargetCommand, s.cfg.TargetArgs...)
	cmd.Env = s.buildChildEnv(ctx, os.Environ())

	childStdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to open child stdin pipe: %w", err)
	}
	defer func() { _ = childStdin.Close() }()

	childStdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to open child stdout pipe: %w", err)
	}

	childStderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("failed to open child stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start target command '%s': %w", s.cfg.TargetCommand, err)
	}

	// Forward stderr directly with zero buffering
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		if clientErr != nil {
			_, _ = io.Copy(clientErr, childStderr)
		}
	}()

	var wg sync.WaitGroup
	errChan := make(chan error, 2)

	// Goroutine 1: Client -> Server (Inbound tools/call and tools/list interception)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = childStdin.Close() }()
		if err := s.pipeClientToServer(ctx, clientIn, childStdin, clientOut); !errors.Is(err, io.EOF) {
			errChan <- err
		}
	}()

	// Goroutine 2: Server -> Client (Outbound tools/list filtering and secret scrubbing)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.pipeServerToClient(ctx, childStdout, clientOut); !errors.Is(err, io.EOF) {
			errChan <- err
		}
	}()

	wg.Wait()

	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	<-stderrDone
	_ = cmd.Wait()

	select {
	case err := <-errChan:
		return err
	default:
		return nil
	}
}

// readBoundedLine reads up to maxBytes until '\n' or EOF without unbounded heap growth.
// If a line exceeds maxBytes, remaining bytes up to '\n' or EOF are drained in fixed chunks and tooLong=true is returned.
func readBoundedLine(r *bufio.Reader, maxBytes int64) ([]byte, bool, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMessageSize
	}

	var acc []byte
	for {
		frag, err := r.ReadSlice('\n')
		if int64(len(acc))+int64(len(frag)) > maxBytes {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, true, err
			}
			return nil, true, err
		}

		acc = append(acc, frag...)
		if err == nil {
			return acc, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return acc, false, err
	}
}

// pipeClientToServer processes inbound JSON-RPC messages from client IDE to MCP server.
func (s *TransportShim) pipeClientToServer(ctx context.Context, r io.Reader, serverIn io.Writer, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(r, 64*1024)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, tooLong, err := readBoundedLine(reader, s.cfg.MaxMessageSize)
		if tooLong {
			writeJSONRPCError(clientOut, nil, ErrCodeInvalidRequest,
				fmt.Sprintf("Conjoiner policy blocked oversized MCP frame (> %d bytes)", s.cfg.MaxMessageSize))
			if err != nil {
				return err
			}
			continue
		}

		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				if cErr := ctx.Err(); cErr != nil {
					return cErr
				}
				forwarded, shouldForward := s.processInboundLine(ctx, trimmed, clientOut)
				if !shouldForward {
					continue
				}
				if !bytes.HasSuffix(forwarded, []byte("\n")) {
					forwarded = append(forwarded, '\n')
				}
				if _, wErr := serverIn.Write(forwarded); wErr != nil {
					return wErr
				}
			}
		}
		if err != nil {
			return err
		}
	}
}

// pipeServerToClient processes outbound responses from MCP server to client IDE.
func (s *TransportShim) pipeServerToClient(ctx context.Context, r io.Reader, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(r, 64*1024)

	for {
		line, tooLong, err := readBoundedLine(reader, s.cfg.MaxMessageSize)
		if tooLong {
			writeJSONRPCError(clientOut, nil, ErrCodeInternalError,
				fmt.Sprintf("Conjoiner blocked oversized downstream MCP response (> %d bytes)", s.cfg.MaxMessageSize))
			if err != nil {
				return err
			}
			continue
		}

		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				transformed := s.handleOutboundLineContext(ctx, trimmed)
				if _, wErr := clientOut.Write(transformed); wErr != nil {
					return wErr
				}
				if !bytes.HasSuffix(transformed, []byte("\n")) {
					if _, wErr := clientOut.Write([]byte("\n")); wErr != nil {
						return wErr
					}
				}
			} else {
				if _, wErr := clientOut.Write(line); wErr != nil {
					return wErr
				}
			}
		}
		if err != nil {
			return err
		}
	}
}

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/conjoiner/pkg/ux"
)

func TestHelperMCPTarget(t *testing.T) {
	runFlag := flag.Lookup("test.run")
	if runFlag == nil || runFlag.Value.String() != "^TestHelperMCPTarget$" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","id":%s,"result":{"method":%q}}`+"\n", string(req.ID), req.Method)
	}
	os.Exit(0)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestMCPShimStdoutPurity(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"blocked_tool","arguments":{}}}`,
	}, "\n") + "\n"

	var outBuf, errBuf syncBuffer
	code := Run(
		context.Background(),
		"mcp-conjoiner-proxy",
		[]string{"--scope", "tool:exec:read_file", "--log-format", "json", "--log-level", "debug", "--", os.Args[0], "-test.run=^TestHelperMCPTarget$"},
		strings.NewReader(requests),
		&outBuf,
		&errBuf,
	)
	if code != ux.ExitOK {
		t.Fatalf("expected ExitOK (%d), got %d (stderr=%q)", ux.ExitOK, code, errBuf.String())
	}

	rawOut := strings.TrimSpace(outBuf.String())
	if rawOut == "" {
		t.Fatal("expected JSON-RPC lines on stdout, got empty")
	}
	lines := strings.Split(rawOut, "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC response lines, got %d: %q", len(lines), rawOut)
	}
	for i, line := range lines {
		var env struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d is not valid JSON (%v): %q", i+1, err, line)
		}
		if env.JSONRPC != "2.0" {
			t.Fatalf("line %d missing jsonrpc 2.0: %q", i+1, line)
		}
	}
}

func TestMCPShimLogFlagValidation(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	for _, tc := range []struct {
		format string
		level  string
	}{
		{"json", "debug"},
		{"JSON", "INFO"},
		{"text", "warn"},
		{"Text", "Error"},
	} {
		var errBuf bytes.Buffer
		logger, err := newConjoinerMCPLogger(tc.format, tc.level, &errBuf)
		if err != nil {
			t.Fatalf("expected valid (%s, %s), got error: %v", tc.format, tc.level, err)
		}
		if logger == nil {
			t.Fatalf("expected non-nil logger for (%s, %s)", tc.format, tc.level)
		}
	}

	invalidCases := [][]string{
		{"mcp", "shim", "--log-format", "xml", "--", "echo", "hi"},
		{"mcp", "shim", "--log-level", "trace", "--", "echo", "hi"},
		{"mcp", "shim", "--log-level", "info+2", "--", "echo", "hi"},
		{"mcp-proxy", "--log-format", "", "--", "echo", "hi"},
		{"mcp-shim", "--log-level", "verbose", "--", "echo", "hi"},
	}
	for _, args := range invalidCases {
		var outBuf, errBuf bytes.Buffer
		code := Run(context.Background(), "conjoiner", args, strings.NewReader(""), &outBuf, &errBuf)
		if code != ux.ExitUsageErr {
			t.Fatalf("args %v: expected ExitUsageErr (%d), got %d", args, ux.ExitUsageErr, code)
		}
		if outBuf.Len() != 0 {
			t.Fatalf("args %v: expected zero stdout bytes, got %q", args, outBuf.String())
		}
	}
}

func TestNewConjoinerMCPLoggerRejectsStdout(t *testing.T) {
	if _, err := newConjoinerMCPLogger("json", "info", os.Stdout); err == nil {
		t.Fatal("expected newConjoinerMCPLogger to fail closed when writer is os.Stdout")
	}
}

func TestMCPCmdNoDuplicateJSONOnDeny(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	var outBuf, errBuf bytes.Buffer
	code := Run(
		context.Background(),
		"conjoiner",
		[]string{"mcp", "shim", "--json", "--", "echo", "hi"},
		strings.NewReader(""),
		&outBuf,
		&errBuf,
	)
	if code == ux.ExitOK {
		t.Fatalf("expected policy deny exit code, got ExitOK")
	}
	if outBuf.Len() != 0 {
		t.Fatalf("expected zero stdout bytes on deny, got %q", outBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(errBuf.Bytes(), &payload); err != nil {
		t.Fatalf("expected single valid JSON object on stderr, got %v: %q", err, errBuf.String())
	}
}

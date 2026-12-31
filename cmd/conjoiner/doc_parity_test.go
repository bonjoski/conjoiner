package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestConjoinerDocsParityAndZeroPrivateRefs(t *testing.T) {
	var helpBuf, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"--help"}, strings.NewReader(""), &helpBuf, &errBuf); code != 0 {
		t.Fatalf("root --help failed: code=%d stderr=%q", code, errBuf.String())
	}
	helpText := helpBuf.String()

	requiredLiveCommands := []string{
		"run",
		"gate",
		"agentpass",
		"token",
		"dpop",
		"mcp",
		"mandate",
		"ledger",
		"doctor",
		"policy",
		"status",
		"explain",
		"completion",
		"version",
	}
	for _, cmd := range requiredLiveCommands {
		if !strings.Contains(helpText, cmd) {
			t.Fatalf("root --help missing live subcommand %q", cmd)
		}
	}

	repoRoot := filepath.Join("..", "..")
	docFiles := []string{"README.md", "llms.txt", "AGENTS.md"}
	bannedDriftRe := regexp.MustCompile(`(?i)(conjoiner\s+(issue|attenuate|verify)\b|bound via ed25519|conjoiner\.sock|audit --verify)`)

	for _, name := range docFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(raw)
		lower := strings.ToLower(text)

		for _, cmd := range requiredLiveCommands {
			if !strings.Contains(text, cmd) {
				t.Errorf("%s missing live subcommand %q", name, cmd)
			}
		}
		if match := bannedDriftRe.FindString(text); match != "" {
			t.Errorf("%s still contains stale v0.1/Ed25519 drift %q", name, match)
		}
		if strings.Contains(lower, "ed25519") {
			t.Errorf("%s still references legacy Ed25519", name)
		}
	}
}

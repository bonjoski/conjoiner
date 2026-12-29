package ux

import (
	"fmt"
	"io"
	"strings"

	kitux "github.com/bonjoski/kit/ux"
)

// Canonical UB-CLI-v2 / UB-MCP-v1 exit codes for Conjoiner.
const (
	ExitOK         = 0
	ExitGeneralErr = 1
	ExitUsageErr   = 2
	ExitPolicyDeny = 10
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant via github.com/bonjoski/kit/ux.
// Every user-facing non-zero failure MUST supply Summary, RemediationCmd, and WhyOneLiner.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`            // Stable machine code, e.g. "CONJOINER_EXPLAIN_DPOP"
	EnvVar         string   `json:"env_var,omitempty"`
	Field          string   `json:"field,omitempty"`
	Summary        string   `json:"summary"`         // Calm 1-line explanation of what paused
	RemediationCmd string   `json:"remediation_cmd"` // Immediate copy-pasteable fix
	WhyOneLiner    string   `json:"why"`             // Single non-blocking educational sentence
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"` // CWE / OWASP / docs links
	ExitCode       int      `json:"exit_code"`
	ExplainTopic   string   `json:"-"` // Optional registered `explain` topic slug (never fabricated from Code)
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return SanitizeSingleLine(e.Summary)
}

// Render writes either machine-readable single-line JSON (--json), calm <=3-line default output,
// or full progressive-disclosure output (--why). All strings are ANSI/control-char sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	tool := e.Tool
	if !asJSON && SanitizeSingleLine(tool) == "" {
		tool = "conjoiner"
	}
	why := e.WhyOneLiner
	deepWhy := e.DeepWhy
	topic := SanitizeSingleLine(strings.ToLower(strings.TrimSpace(e.ExplainTopic)))
	if !asJSON && !showWhy && strings.TrimSpace(SanitizeTerminalText(deepWhy)) != "" && topic != "" {
		cleanTool := SanitizeSingleLine(tool)
		cleanWhy := SanitizeSingleLine(why)
		hint := fmt.Sprintf("re-run with --why or `%s explain %s` for details", cleanTool, topic)
		if cleanWhy != "" {
			why = fmt.Sprintf("%s (%s)", cleanWhy, hint)
		} else {
			why = fmt.Sprintf("Run `%s explain %s` (or re-run with --why) for details.", cleanTool, topic)
		}
		// Hint already incorporated into WhyOneLiner; suppress duplicate kit/ux hint.
		deepWhy = ""
	}
	ke := kitux.FixForwardError{
		Tool:           tool,
		Code:           e.Code,
		EnvVar:         e.EnvVar,
		Field:          e.Field,
		Summary:        e.Summary,
		RemediationCmd: e.RemediationCmd,
		WhyOneLiner:    why,
		DeepWhy:        deepWhy,
		References:     e.References,
		ExitCode:       e.ExitCode,
	}
	return ke.Render(w, asJSON, showWhy)
}

// ValidateRemediationToken enforces strict allowlist quoting for tokens interpolated
// into FixForwardError.RemediationCmd so untrusted input can never smuggle shell metacharacters,
// flags, path traversal, or Unicode homoglyphs into copy-pasteable commands.
func ValidateRemediationToken(token string) bool {
	if strings.HasPrefix(token, ":") {
		return false
	}
	return kitux.ValidateRemediationToken(strings.ReplaceAll(token, ":", "a"))
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/PM/APC, C0/C1 control characters, DEL,
// and Unicode bidi override characters to prevent terminal injection and clipboard hijacking.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}

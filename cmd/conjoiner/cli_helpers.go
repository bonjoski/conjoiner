package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	kitbuildinfo "github.com/bonjoski/kit/buildinfo"
	"github.com/bonjoski/conjoiner/pkg/ux"
	"github.com/bonjoski/conjoiner/pkg/version"
)

func isConjoinerStrictMode() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CONJOINER_STRICT_MODE")))
	return v == "1" || v == "true" || v == "yes"
}

func resolveActiveSessionID() string {
	if s := strings.TrimSpace(os.Getenv("CONJOINER_SESSION_ID")); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID"))
}

// resolveConjoinerRuntimeDir resolves CONJOINER_RUNTIME_DIR (or ~/.conjoiner), refusing symlinked directories.
func resolveConjoinerRuntimeDir() (string, error) {
	var dir string
	if envDir := strings.TrimSpace(os.Getenv("CONJOINER_RUNTIME_DIR")); envDir != "" {
		dir = filepath.Clean(envDir)
	} else {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("cannot resolve user home directory for conjoiner runtime dir: %w", err)
		}
		dir = filepath.Join(home, ".conjoiner")
	}

	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", fmt.Errorf("refusing symlinked or non-directory conjoiner runtime path %s", dir)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("failed stating runtime dir %s: %w", dir, err)
	}
	return dir, nil
}

const maxStdinTokenBytes = 1 << 20 // 1 MiB max stdin token/pass input

func resolveValueOrStdin(flagVal string, stdin io.Reader, flagName string) (string, error) {
	if strings.TrimSpace(flagVal) != "-" {
		return flagVal, nil
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxStdinTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed reading %s from stdin: %w", flagName, err)
	}
	if len(raw) > maxStdinTokenBytes {
		return "", fmt.Errorf("%s from stdin exceeds %d-byte limit", flagName, maxStdinTokenBytes)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", fmt.Errorf("%s received empty stdin input ('-')", flagName)
	}
	return trimmed, nil
}

func defaultJSONOutput() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("CONJOINER_OUTPUT")), "json")
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

func resolveJSONFlag(args []string, fallback bool) bool {
	return resolveBoolFlagDefault(args, "json", fallback)
}

func resolveBoolFlag(args []string, name string) bool {
	return resolveBoolFlagDefault(args, name, false)
}

func resolveBoolFlagDefault(args []string, name string, fallback bool) bool {
	val := fallback
	longFlag := "--" + name
	shortFlag := "-" + name
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case a == longFlag || a == shortFlag:
			val = true
		case strings.HasPrefix(a, longFlag+"="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, longFlag+"=")); err == nil {
				val = parsed
			}
		case strings.HasPrefix(a, shortFlag+"="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, shortFlag+"=")); err == nil {
				val = parsed
			}
		}
	}
	return val
}

func parseConjoinerFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usageHeader, errCode, remediationCmd string) (int, bool) {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandHelp(stdout, usageHeader, fs)
			return ux.ExitOK, false
		}
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		return renderUsageErr(stderr, errCode, err.Error(), remediationCmd, asJSON, showWhy), false
	}
	return ux.ExitOK, true
}

func printSubcommandHelp(w io.Writer, usageHeader string, fs *flag.FlagSet) {
	_, _ = fmt.Fprintf(w, "%s\n\nFlags:\n", usageHeader)
	fs.VisitAll(func(f *flag.Flag) {
		prefix := "--"
		if len(f.Name) == 1 {
			prefix = "-"
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" {
			def = fmt.Sprintf(" (default %s)", f.DefValue)
		}
		_, _ = fmt.Fprintf(w, "  %s%-26s %s%s\n", prefix, f.Name, f.Usage, def)
	})
}

func renderUsageErr(stderr io.Writer, code, msg, fix string, asJSON, showWhy bool) int {
	ffe := &ux.FixForwardError{
		Tool:           "conjoiner",
		Code:           code,
		Summary:        msg,
		RemediationCmd: fix,
		WhyOneLiner:    "Run `conjoiner --help` or `conjoiner <command> --help` to inspect supported syntax and flags.",
		ExitCode:       ux.ExitUsageErr,
	}
	_ = ffe.Render(stderr, asJSON, showWhy)
	return ux.ExitUsageErr
}

func renderPolicyDeny(stderr io.Writer, code, msg, fix, why, topic string, asJSON, showWhy bool) int {
	ffe := &ux.FixForwardError{
		Tool:           "conjoiner",
		Code:           code,
		Summary:        msg,
		RemediationCmd: fix,
		WhyOneLiner:    why,
		ExitCode:       ux.ExitPolicyDeny,
		ExplainTopic:   topic,
	}
	_ = ffe.Render(stderr, asJSON, showWhy)
	return ux.ExitPolicyDeny
}

func buildCommit() string {
	info := kitbuildinfo.Resolve("conjoiner", version.Version, "", "")
	c := strings.TrimSpace(info.Commit)
	if c == "" || c == "none" {
		return "dev"
	}
	if len(c) > 12 {
		return c[:12]
	}
	return c
}

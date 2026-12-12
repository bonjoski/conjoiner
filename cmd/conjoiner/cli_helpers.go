package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/ux"
)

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
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && strings.TrimSpace(s.Value) != "" {
				if len(s.Value) > 12 {
					return s.Value[:12]
				}
				return s.Value
			}
		}
	}
	return "dev"
}

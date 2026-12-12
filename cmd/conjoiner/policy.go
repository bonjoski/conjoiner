package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/conjoiner/pkg/epvp"
)

func runPolicy(args []string) int {
	return runPolicyIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runPolicyIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return renderUsageErr(stderr, "CONJOINER_POLICY_SUBCOMMAND", "policy subcommand is required (manifest or validate)", "conjoiner policy --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		fmt.Fprintln(stdout, "Usage: conjoiner policy <manifest|validate> [--json|--stdin]")
		return 0
	}
	switch args[0] {
	case "manifest":
		fs := flag.NewFlagSet("conjoiner policy manifest", flag.ContinueOnError)
		_ = fs.Bool("json", true, "Emit PPMS v1 manifest JSON")
		if code, ok := parseConjoinerFlags(fs, args[1:], stdout, stderr, "Usage: conjoiner policy manifest [--json]", "CONJOINER_POLICY_FLAGS", "conjoiner policy manifest --json"); !ok {
			return code
		}
		if fs.NArg() > 0 {
			return renderUsageErr(stderr, "CONJOINER_POLICY_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "conjoiner policy manifest --json", resolveJSONFlag(args[1:], defaultJSONOutput()), false)
		}
		raw := epvp.ManifestBytes()
		_, _ = stdout.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			_, _ = fmt.Fprintln(stdout)
		}
		return 0
	case "validate":
		fs := flag.NewFlagSet("conjoiner policy validate", flag.ContinueOnError)
		useStdin := fs.Bool("stdin", false, "Read EPVP v1 JSON envelope from stdin (required)")
		if code, ok := parseConjoinerFlags(fs, args[1:], stdout, stderr, "Usage: conjoiner policy validate --stdin", "CONJOINER_POLICY_FLAGS", "conjoiner policy validate --stdin"); !ok {
			return code
		}
		if !*useStdin || fs.NArg() > 0 {
			return renderUsageErr(stderr, "CONJOINER_POLICY_ARGS", "conjoiner policy validate requires --stdin with no positional arguments", "conjoiner policy validate --stdin", resolveJSONFlag(args[1:], defaultJSONOutput()), false)
		}
		resp := epvp.ValidateReader(stdin)
		_ = json.NewEncoder(stdout).Encode(resp)
		if !resp.Valid {
			return 1
		}
		return 0
	default:
		return renderUsageErr(stderr, "CONJOINER_POLICY_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown policy subcommand %q (expected manifest or validate)", args[0]), "conjoiner policy --help", resolveJSONFlag(args, defaultJSONOutput()), false)
	}
}

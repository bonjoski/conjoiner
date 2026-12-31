package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/attenuation"
	"github.com/bonjoski/conjoiner/pkg/mandate"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

func runMandateCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const mandateUsage = `Usage: conjoiner mandate compile [--ai] [--ceiling <scopes>] [--json] <natural-language-policy>

Subcommands:
  compile  Compile a natural language policy into deterministic capability scopes`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_MANDATE_SUBCOMMAND", "mandate subcommand is required (compile)", "conjoiner mandate --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, mandateUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "compile":
		return runMandateCompile(ctx, args[1:], stdout, stderr)
	default:
		return renderUsageErr(stderr, "CONJOINER_MANDATE_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown mandate subcommand %q", args[0]), "conjoiner mandate --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func runMandateCompile(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("conjoiner mandate compile", flag.ContinueOnError)
	aiFlag := fs.Bool("ai", false, "Use local sovereign AI inference to compile instructions into scopes")
	ceilingFlag := fs.String("ceiling", "", "Comma-separated ceiling scopes bounding compiled output (required with --ai)")
	allowUnbounded := fs.Bool("allow-unbounded-ceiling", false, "Opt-out to permit mandate compile --ai without --ceiling (emits stderr WARN; blocked under CONJOINER_STRICT_MODE=1)")
	jsonFlag := fs.Bool("json", defaultJSONOutput(), "Output compiled capability scopes as JSON")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, "Usage: conjoiner mandate compile [--ai --ceiling <scopes>] [--allow-unbounded-ceiling] [--json] <instruction>", "CONJOINER_MANDATE_FLAGS", "conjoiner mandate compile --ceiling \"fs:read:./src\" \"read ./src\""); !ok {
		return code
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return renderUsageErr(stderr, "CONJOINER_MANDATE_MISSING_INSTRUCTION", "missing natural language policy instruction", "conjoiner mandate compile \"read ./src\"", *jsonFlag, *showWhy)
	}
	instruction := strings.Join(rest, " ")

	if *aiFlag && strings.TrimSpace(*ceilingFlag) == "" {
		if isConjoinerStrictMode() || !*allowUnbounded {
			return renderUsageErr(stderr, "CONJOINER_MANDATE_CEILING_REQUIRED",
				"--ceiling <scopes> is required by default with `mandate compile --ai` (pass --allow-unbounded-ceiling unless CONJOINER_STRICT_MODE=1)",
				"conjoiner mandate compile --ai --ceiling \"fs:read:./src\" \"read ./src\"", *jsonFlag, *showWhy)
		}
		_, _ = fmt.Fprintln(stderr, "WARN: --allow-unbounded-ceiling active on `mandate compile --ai`; AI scope output is unattenuated")
	}

	var (
		res *mandate.Result
		err error
	)
	if strings.TrimSpace(*ceilingFlag) != "" {
		ceilingSet, cErr := attenuation.NewScopeSet(splitScopes(*ceilingFlag)...)
		if cErr != nil {
			return renderUsageErr(stderr, "CONJOINER_MANDATE_INVALID_CEILING", fmt.Sprintf("invalid --ceiling: %v", cErr), "conjoiner mandate compile --ceiling \"fs:read:./src\" <instruction>", *jsonFlag, *showWhy)
		}
		res, err = mandate.CompileWithCeiling(ctx, instruction, *aiFlag, ceilingSet)
	} else {
		res, err = mandate.Compile(ctx, instruction, *aiFlag)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "conjoiner mandate compile failed: %v\n", err)
		return ux.ExitGeneralErr
	}

	if *jsonFlag {
		data, _ := json.MarshalIndent(res, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(data))
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Compiled Capability Scopes (%d):\n", len(res.Scopes))
	for _, s := range res.Scopes {
		_, _ = fmt.Fprintf(stdout, "  - %s\n", s)
	}
	if res.Advisory != "" {
		_, _ = fmt.Fprintln(stdout, "\n[Local Redacted AI Advisory]")
		_, _ = fmt.Fprintln(stdout, res.Advisory)
	}
	return ux.ExitOK
}

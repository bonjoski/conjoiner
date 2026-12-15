package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/ux"
)

func runCompletionCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, `Usage: conjoiner completion <bash|zsh|fish>

Examples:
  source <(conjoiner completion bash)
  conjoiner completion zsh > "${fpath[1]}/_conjoiner"
  conjoiner completion fish | source`)
		return ux.ExitOK
	}

	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON errors on stderr")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, "Usage: conjoiner completion <bash|zsh|fish>", "CONJOINER_COMPLETION_FLAGS", "conjoiner completion zsh"); !ok {
		return code
	}
	if fs.NArg() != 1 {
		return renderUsageErr(stderr, "CONJOINER_COMPLETION_ARGS", "specify exactly one shell: bash, zsh, or fish", "conjoiner completion bash", *asJSON, *showWhy)
	}

	shell := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	switch shell {
	case "bash":
		_, _ = fmt.Fprint(stdout, conjoinerBashCompletion)
		return ux.ExitOK
	case "zsh":
		_, _ = fmt.Fprint(stdout, conjoinerZshCompletion)
		return ux.ExitOK
	case "fish":
		_, _ = fmt.Fprint(stdout, conjoinerFishCompletion)
		return ux.ExitOK
	default:
		return renderUsageErr(stderr, "CONJOINER_COMPLETION_SHELL", fmt.Sprintf("unsupported shell %q (expected bash, zsh, or fish)", shell), "conjoiner completion zsh", *asJSON, *showWhy)
	}
}

const conjoinerBashCompletion = `_conjoiner_completions() {
  local cur cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  cmds="run gate agentpass token dpop mcp mandate ledger doctor policy status explain completion version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi
  case "${COMP_WORDS[1]}" in
    token)
      COMPREPLY=( $(compgen -W "issue attenuate verify revoke" -- "${cur}") )
      return 0 ;;
    agentpass|pass)
      COMPREPLY=( $(compgen -W "issue attenuate verify mint-token exec" -- "${cur}") )
      return 0 ;;
    dpop)
      COMPREPLY=( $(compgen -W "keygen" -- "${cur}") )
      return 0 ;;
    gate)
      COMPREPLY=( $(compgen -W "exec" -- "${cur}") )
      return 0 ;;
    mcp)
      COMPREPLY=( $(compgen -W "shim audit" -- "${cur}") )
      return 0 ;;
    mandate)
      COMPREPLY=( $(compgen -W "compile" -- "${cur}") )
      return 0 ;;
    ledger)
      COMPREPLY=( $(compgen -W "verify" -- "${cur}") )
      return 0 ;;
    policy)
      COMPREPLY=( $(compgen -W "manifest validate" -- "${cur}") )
      return 0 ;;
    explain)
      COMPREPLY=( $(compgen -W "dpop scope blast-radius kill-switch mcp" -- "${cur}") )
      return 0 ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
      return 0 ;;
  esac
}
complete -F _conjoiner_completions conjoiner
`

const conjoinerZshCompletion = `#compdef conjoiner
_conjoiner() {
  local -a commands
  commands=(
    'run:Execute tool through deterministic policy gateway (alias for gate exec)'
    'gate:Deterministic policy gateway execution'
    'agentpass:Human-supervised AgentPass delegation and minting'
    'token:Manage ML-DSA-87 DPoP capability tokens'
    'dpop:Generate ephemeral ML-DSA-87 DPoP keypairs'
    'mcp:MCP STDIO transport shim and manifest audit'
    'mandate:Compile natural language mandates into bounded capability scopes'
    'ledger:Verify cryptographic SHA-512/ML-DSA-87 WAL intent ledgers'
    'doctor:Inspect and repair runtime dir, broker key, and session posture'
    'policy:Emit PPMS manifest or validate EPVP envelopes'
    'status:Show broker, runtime dir, and session revocation readiness'
    'explain:Explain dpop, scope, blast-radius, kill-switch, or mcp'
    'completion:Generate shell completion scripts (bash, zsh, fish)'
    'version:Display Conjoiner version and build provenance'
  )
  _describe 'command' commands
}
_conjoiner "$@"
`

const conjoinerFishCompletion = `complete -c conjoiner -f -n '__fish_use_subcommand' -a 'run gate agentpass token dpop mcp mandate ledger doctor policy status explain completion version help'
complete -c conjoiner -f -n '__fish_seen_subcommand_from token' -a 'issue attenuate verify revoke'
complete -c conjoiner -f -n '__fish_seen_subcommand_from agentpass pass' -a 'issue attenuate verify mint-token exec'
complete -c conjoiner -f -n '__fish_seen_subcommand_from mcp' -a 'shim audit'
complete -c conjoiner -f -n '__fish_seen_subcommand_from ledger' -a 'verify'
complete -c conjoiner -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
`

# Use Case 04: Subagent MCP Attenuation, `UB-MCP-v1` Denials & `BLPR-v1` SIR Lineage

> **Goal:** Gate local MCP servers through `conjoiner`'s `mcp-conjoiner-proxy` / `conjoiner mcp shim` so subagent tool calls receive FIPS 204 ML-DSA-87 DPoP + monotonic `TokenScope ∩ FlagScope` enforcement, return 1-turn `UB-MCP-v1` self-correction payloads on denial, and link Conjoiner's `SignedIntentReceipt` (SIR) into downstream `BLPR-v1` provenance receipts.

---

## 1. Problem Statement

Autonomous subagents often share a coordinator's MCP servers (filesystem, git, database, browser). Without an inline STDIO capability broker, any prompt-injected subagent inherits the full toolset exposed by every configured MCP server and can invoke destructive tools (`write_file`, `delete_repo`) or leak credentials back into model context.

## 2. When to Use This

- Use **`conjoiner mcp shim` / `mcp-conjoiner-proxy`** whenever delegating MCP tool access to a subagent or opting an IDE workspace into zero-standing-privilege tool attenuation.
- Use **`conjoiner gate exec`** for standalone CLI subcommands rather than long-lived JSON-RPC STDIO MCP servers.

## 3. Architecture / Flow

```mermaid
flowchart LR
    Coord["Coordinator Agent"] -->|"1. token issue -> token attenuate (-)"| ChildTok["Attenuated ML-DSA-87 TaskToken (30s TTL)"]
    ChildTok -->|"CONJOINER_TOKEN + --scope"| Shim["mcp-conjoiner-proxy / conjoiner mcp shim<br/>(TokenScope ∩ FlagScope)"]
    Shim -->|"Allowed tools/list & tools/call<br/>(+ _meta.FABRIAL_SESSION_ID, CONJOINER_SIR_ID)"| Server["Downstream MCP Server<br/>(Sanitized Env)"]
    Shim -->|"Denied tool / invalid DPoP / taint"| Deny["UB-MCP-v1 JSON-RPC Denial (exit_code: 10)"]
```

## 4. Prerequisites

- `conjoiner` and `mcp-conjoiner-proxy` installed (`brew install bonjoski/tap/conjoiner`).
- Local runtime initialized (`conjoiner doctor --fix` -> `overall_status: READY`, `~/.conjoiner/broker.mldsa87.key` mode `0600`).
- Optional: `fabrial` (`brew install bonjoski/tap/fabrial`) for multi-IDE wiring (`fabrial init --mcp --conjoiner-wrap`).

## 5. Step-by-Step Recipe

### Step 1: Wire IDE MCP Configs Through `mcp-conjoiner-proxy`
```bash
# Preview wrapped MCP entries first, then apply atomically
fabrial init --mcp --conjoiner-wrap
fabrial init --mcp --conjoiner-wrap --apply
```

### Step 2: Issue & Attenuate a Subagent Token (+ Optional ML-DSA-87 DPoP Keypair)
```bash
eval "$(fabrial session begin)"

PARENT=$(conjoiner token issue --scope "tool:exec:read_file,tool:exec:list_dir,tool:exec:write_file" --ttl 30s)
CHILD=$(echo "$PARENT" | conjoiner token attenuate --parent - --requested-scope "tool:exec:read_file,tool:exec:list_dir" --ttl 30s)

# Generate an ephemeral FIPS 204 ML-DSA-87 DPoP keypair if sending per-call DPoP proofs in params._meta.dpop
DPOP_KEY=$(conjoiner dpop keygen --json)
```

### Step 3: Supply Explicit Scope / Token Authorization to the Wrapped MCP Entry
`mcp-conjoiner-proxy` **fails closed** (`CONJOINER_MCP_SHIM_AUTH_DENIED`, exit `10`) unless `--scope` (`CONJOINER_SCOPES`) and/or `--token` (`CONJOINER_TOKEN`) is supplied:

```json
{
  "mcpServers": {
    "filesystem-subagent": {
      "command": "mcp-conjoiner-proxy",
      "args": [
        "--scope", "tool:exec:read_file",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "./src"
      ],
      "env": {
        "CONJOINER_TOKEN": "<CHILD_TOKEN_JSON_OR_JWT>",
        "CONJOINER_SESSION_ID": "subagent-worktree-01"
      }
    }
  }
}
```
When both `CONJOINER_TOKEN` and `--scope` are set, the shim computes the strict intersection `TokenScope ∩ FlagScope` (`tool:exec:read_file` here, blocking `list_dir` and `write_file`).

## 6. Verification & Output

Verify fail-closed refusal without auth, superset attenuation denial, and live JSON-RPC filtering:
```bash
# 1. Missing auth fails closed with exit 10
mcp-conjoiner-proxy -- /bin/cat </dev/null; echo "exit=$?"

# 2. Superset attenuation attempt fails closed with exit 10
echo "$CHILD" | conjoiner token attenuate --parent - --requested-scope "tool:exec:write_file"; echo "exit=$?"

# 3. Out-of-scope tools/call returns CONJOINER_DENY_SCOPE; in-scope forwards with _meta lineage
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"README.md"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}\n' \
  | conjoiner mcp shim --scope "tool:exec:read_file" --token "$CHILD" -- /bin/cat
```
Expected output:
```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"Monotonic scope attenuation denied tool invocation: write_file (required: tool:exec:write_file)","data":{"schema_version":"ub-cli-v2","tool":"conjoiner","code":"CONJOINER_DENY_SCOPE","exit_code":10,"retryable":false,"summary":"Paused tool 'write_file': capability is outside granted monotonic scope.","remediation_cmd":"conjoiner explain scope --why","why":"Subagent tool invocations require an explicit matching scope within the attenuated delegation chain."}}}
{"id":2,"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"FABRIAL_SESSION_ID":"agent-root:delegated:..."},"arguments":{"path":"README.md"},"name":"read_file"}}
```

## 7. Security Invariants

* **Fail-Closed `TokenScope ∩ FlagScope`:** Neither empty auth nor wildcard `*` fallback is permitted; `--scope` can only narrow an active `CONJOINER_TOKEN`, never widen it.
* **Environment Scrubbing (`SanitizeChildEnv`):** Broker keys (`CONJOINER_ROOT_KEY`, `CONJOINER_*`), cloud/API credentials (`AWS_*`, `GITHUB_*`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`), and dynamic linker vars (`LD_*`, `DYLD_*`) are stripped before spawning the child MCP server.
* **Outbound Redaction & Prompt-Injection Defense:** Outbound tool outputs are scrubbed for secret patterns (`--scrub-secrets` default `true`), `tools/list` responses omit out-of-scope tools, and JSON-RPC batch arrays or duplicate keys fail closed.
* **Lineage Propagation:** Propagates `FABRIAL_SESSION_ID` and `CONJOINER_SIR_ID` (`rcpt_...`) via child env and JSON-RPC `_meta`.

## 8. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `CONJOINER_MCP_SHIM_AUTH_DENIED` (`exit 10`) on startup | `mcp-conjoiner-proxy` invoked (e.g. via `--conjoiner-wrap`) with neither `--scope`/`CONJOINER_SCOPES` nor `--token`/`CONJOINER_TOKEN` | Add `--scope "tool:exec:<tool>"` to `args` or export `CONJOINER_TOKEN` in the MCP `env` block. |
| `CONJOINER_TOKEN_EXPIRED` (`exit 10`) mid-session | Ephemeral 30s `TaskToken` TTL elapsed | Re-issue/attenuate a fresh short-lived token (`conjoiner token issue --ttl 30s`), or use `--scope` for long-lived IDE session bounds paired with per-call `CONJOINER_TOKEN` on subagents. |
| `CONJOINER_SCOPE_ESCALATION_DENIED` (`exit 10`) | Requested subagent scope is not a strict subset of parent token | Inspect parent scopes and request only needed `tool:exec:<tool>` capabilities. |

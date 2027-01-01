# Conjoiner (`bonjoski/conjoiner`)

[![CI](https://github.com/bonjoski/conjoiner/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/conjoiner/actions/workflows/ci.yml)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope**: Conjoiner is strictly an unmanaged local CLI utility and Go reference implementation of IETF RFC 9449 (DPoP) and NIST SP 800-207A tenets for personal developer agent workflows. It does not provide enterprise Identity Provider (IdP) services, centralized IAM, or fleet-wide policy servers.

> **Deterministic Tool Gateway & RFC 9449 DPoP Token Reference Implementation**  
> Implementing the NIST 10 Design Tenets for Agentic Non-Human Identity (NHI)

---

## Overview

`Conjoiner` is an inline cryptographic broker and deterministic authorization gateway that bridges probabilistic AI agent reasoning (Cursor, Claude Code, LangChain, MCP) with deterministic tool execution.

### Key Capabilities:
- **IETF RFC 8693 Token Exchange:** Exchanges parent agent identity for short-lived, task-bound child tokens.
- **IETF RFC 9449 DPoP (Demonstrating Proof-of-Possession, CNSA 2.0):** Binds ephemeral tokens to agent-generated FIPS 204 **ML-DSA-87** keypairs (supporting both full AKP JWK and `kid`-compact `~6.4 KiB` proofs with a strict `16 KiB` header cap and `SHA-512` JTI replay digests), neutralizing bearer token theft and replay attacks.
- **Ephemeral Lifespans (NIST Tenet #3):** Strict default 30-second TTL (configurable up to 60-second policy ceiling).
- **Cryptographic Scope Attenuation (NIST Tenet #4):** Enforces `ChildScope = ParentScope ∩ RequestedScope` via monotonic delegation chains. Denies any superset permission expansion.
- **Deterministic Policy Gateway (NIST Tenet #8):** Separates probabilistic prompt reasoning from tool execution. The agent never receives downstream credentials; Conjoiner evaluates deterministic AST/allowlists and executes tools atomically.
- **MCP Schema-Hash & OAuth Issuer Pinning (`conjoiner mcp pin` / `oauth-check`):** Pin canonical JCS (`RFC 8785` + `NFKC`) `SHA-512` hashes of `tools/list` definitions and `https://` OAuth issuers, failing closed (`exit 10`) on schema drift, HTTP redirects (`ErrUseLastResponse`), or RFC 1918/loopback/CGNAT/IMDS SSRF.

---

## Architecture & Data Flow

```
Parent Agent (Probabilistic)
      │
      ▼ (Request Task Token)
Conjoiner Broker ──► Signs Ephemeral DPoP Token (30s TTL, ML-DSA-87)
      │
      ▼ (Sub-Agent Delegation)
Attenuating Scope Engine ──► Validates ChildScope ⊆ ParentScope
      │
      ▼ (Tool Invocation Request with DPoP Proof)
Deterministic Policy Gateway
      ├── Validates DPoP Binding (token.cnf.jkt == proof.jwk.thumbprint)
      ├── Checks Replay Cache (JTI replay denial)
      ├── Verifies Scope & Argument Sanitization (no shell injection)
      └── Executes Tool Directly (Zero TOCTOU / Zero Credential Exposure)
```

---

## Directory Layout

```
.
├── cmd/
│   └── conjoiner/          # CLI (token, agentpass, dpop, gate/run, mcp, mandate, ledger, doctor, policy, status, explain, completion, version)
├── pkg/
│   ├── aiboundary/         # In-app AI blast-radius policy, HTTP/MCP adapters, 1-flip kill-switch & strict JSON guard
│   ├── agentpass/          # Human-supervised AgentPass delegation, biometric/hardware gate & tool token minting
│   ├── attenuation/        # Scope parsing, monotonic subset validation, delegation & workflow envelopes
│   ├── containment/        # Repo-confined inode pinning path validator
│   ├── epvp/               # PPMS v1 & EPVP v1 policy manifest validation
│   ├── gateway/            # Deterministic policy gateway & SafeLocalExecutor
│   ├── ledger/             # Hash-chained (SHA-512) & ML-DSA-87 signed WAL intent receipts
│   ├── mandate/            # Deterministic & ceiling-bounded AI mandate compiler
│   ├── mcp/                # Transparent STDIO MCP shim (`conjoiner mcp shim`), JCS SHA-512 schema pinning & OAuth SSRF gatekeeper
│   ├── token/              # RFC 8693 Token Exchange, RFC 9449 ML-DSA-87 DPoP, replay & scoped revocation
│   └── ux/                 # UB-CLI-v2 Fix-Forward error renderer & ANSI/shell sanitizer
├── go.mod
└── README.md
```

---

## 60-Second Quickstart & CLI Usage (`v0.5.2`)

### 0. Pre-Flight Readiness Check
Verify/repair runtime dir (`CONJOINER_RUNTIME_DIR` or `~/.conjoiner`, mode `0700`), `ML-DSA-87` broker key (`0600`), revocations, and session isolation:
```bash
conjoiner doctor --fix
```

### 1. Issue Ephemeral Root Token (30s TTL, ML-DSA-87 + SHA-512)
```bash
TOKEN_JSON=$(conjoiner token issue --scope "fs:read:./src,tool:exec:git:status" --ttl 30s)
```

### 2. Attenuate Scope for Sub-Agent (Valid Subset)
```bash
echo "$TOKEN_JSON" | conjoiner token attenuate --parent - --requested-scope "fs:read:./src"
```

### 3. Privilege Escalation Attempt (Superset Denied, Exit `10`)
```bash
conjoiner token attenuate --parent "$TOKEN_JSON" --requested-scope "fs:write:/etc"
# Exits with Code 10 (policy/attenuation denial):
# CONJOINER_SCOPE_ESCALATION_DENIED: requested scope violates attenuation invariant (not a strict subset)
```

### 4. Bounded AI Mandate Compilation (`--ceiling` Default Fail-Closed)
```bash
conjoiner mandate compile --ai --ceiling "fs:read:./src" "read source files in ./src"
```

### 5. Canonical MCP Transport Shim & Subagent Attenuation (`conjoiner mcp shim`)
Enforce fail-closed `TokenScope ∩ FlagScope` intersection (`CONJOINER_TOKEN` ∩ `--scope`), outbound secret scrubbing, and `UB-MCP-v1` structured denials (`exit 10`):
```bash
# 1. Mint a parent token and monotonically attenuate it for a subagent (30s TTL)
PARENT_JSON=$(conjoiner token issue --scope "tool:exec:read_file,tool:exec:list_dir,tool:exec:write_file" --ttl 30s)
CHILD_JSON=$(echo "$PARENT_JSON" | conjoiner token attenuate --parent - --requested-scope "tool:exec:read_file,tool:exec:list_dir" --ttl 30s)

# 2. Optional: generate an ephemeral ML-DSA-87 DPoP keypair for proof-of-possession calls
DPOP_KEY_JSON=$(conjoiner dpop keygen --json)

# 3. Proxy an MCP server with fail-closed TokenScope ∩ FlagScope attenuation
# (accepts --log-format=json|text and --log-level=debug|info|warn|error, emitted strictly to stderr)
conjoiner mcp shim --scope "tool:exec:read_file" --token "$CHILD_JSON" -- npx -y @modelcontextprotocol/server-filesystem ./src
```

#### MCP Schema-Hash Pinning & OAuth Discovery SSRF Gatekeeper
Defend against post-approval MCP tool schema rug-pulls (`tools/list` drift) and untrusted OAuth discovery/return-URL SSRF:
```bash
# 1. Compute & atomically pin canonical JCS (NFKC + sorted keys) SHA-512 hashes (mode 0600)
conjoiner mcp pin --manifest ./tools-list.json --server-id fs-local --oauth-issuer "https://auth.bonjo.dev" --out ~/.conjoiner/mcp-pins.json

# 2. Verify a tools/list payload offline against pinned hashes (exits 10 on drift/smuggling)
conjoiner mcp pin --verify --manifest ./tools-list.json --pins ~/.conjoiner/mcp-pins.json --server-id fs-local

# 3. Enforce schema-hash pins live inside `conjoiner mcp shim`
conjoiner mcp shim --scope "tool:exec:read_file" --schema-pins ~/.conjoiner/mcp-pins.json --server-id fs-local -- npx -y @modelcontextprotocol/server-filesystem ./src

# 4. Verify OAuth discovery & dynamic return URLs against pinned issuer, redirects, and RFC 1918/loopback/CGNAT/IMDS SSRF
conjoiner mcp oauth-check --pinned-issuer "https://auth.bonjo.dev" --discover --return-url "https://app.bonjo.dev/oauth/callback" --allowed-return-hosts "app.bonjo.dev"
```
> **Loopback HTTP/SSE MCP Guard (`pkg/mcp`):** `LoopbackHTTPGuard` / `HTTPTransportServer` enforce exact loopback `Host` header pinning (`127.0.0.1:<port>`, `[::1]:<port>`, `localhost:<port>`), reject non-allowlisted `Origin` headers, strip any wildcard `Access-Control-Allow-Origin: *`, and fail closed (`403 Forbidden`) on unauthenticated Dynamic Client Registration (`POST /register`). If a client receives `403` (`CONJOINER_MCP_HOST_DENIED`, `CONJOINER_MCP_ORIGIN_DENIED`, or `CONJOINER_MCP_DCR_DISABLED`), connect directly to the bound loopback address without cross-origin browser headers or unauthenticated `/register` calls.

#### IDE & Subagent Broker Opt-In (`fabrial init --mcp --conjoiner-wrap`)
Wire your IDE MCP servers through `mcp-conjoiner-proxy` (installed alongside `conjoiner` via Homebrew):
```bash
fabrial init --mcp --conjoiner-wrap --apply
```
> **Fail-Closed Auth Requirement:** `mcp-conjoiner-proxy` refuses to start without explicit authorization (`CONJOINER_MCP_SHIM_AUTH_DENIED`, exit `10`). Always supply `--scope` (or `CONJOINER_SCOPES`) and/or an active `CONJOINER_TOKEN` (from `conjoiner token issue` / `conjoiner token attenuate`) in the wrapped server entry, plus `CONJOINER_SESSION_ID` for worktree isolation:
```json
{
  "mcpServers": {
    "filesystem-attenuated": {
      "command": "mcp-conjoiner-proxy",
      "args": ["--scope", "tool:exec:read_file,tool:exec:list_dir", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./src"],
      "env": {
        "CONJOINER_TOKEN": "<attenuated-task-token-jwt-or-json>",
        "CONJOINER_SESSION_ID": "subagent-worktree-01"
      }
    }
  }
}
```

### 6. Sovereign AgentPass (Accountable Human-Supervised Agent Sessions)

Conjoiner provides an open-standard, zero-standing-privilege counterweight to proprietary commercial platforms, delivering local developer workstation governance without cloud lock-in or mobile push latency:

```bash
# 1. Issue an AgentPass tied to a named human supervisor and initial scope
PASS_JSON=$(conjoiner agentpass issue \
  --supervisor "developer@bonjo.dev" \
  --agent "agent:cursor:main" \
  --scope "repo:read,git:status,git:commit" \
  --ttl 1h \
  --json)

# 2. Attenuate pass for a child subagent (enforces ChildScope = ParentScope ∩ RequestedScope)
CHILD_PASS=$(conjoiner agentpass attenuate \
  --parent "$PASS_JSON" \
  --child-agent "agent:cursor:sub-01" \
  --requested-scope "repo:read,git:commit" \
  --json)

# 3. Check scope (--dry-run) or mint a short-lived, single-use 30s tool execution token (-q / --raw)
conjoiner agentpass mint-token --pass "$CHILD_PASS" --action "git:commit" --dry-run
conjoiner agentpass mint-token --pass "$CHILD_PASS" --action "git:commit" --raw
```

### Exit Codes & Mutating vs. Read-Only Boundaries

| Boundary | Commands | Behavior / Side Effects |
| :--- | :--- | :--- |
| **Read-Only** | `status`, `doctor` (without `--fix`), `token verify`, `agentpass verify`, `mandate compile`, `ledger verify`, `mcp audit` (without `--purge`), `gate exec --dry-run`, `explain`, `policy`, `completion`, `version` | Never mutates runtime keys, revocations, or executes child processes |
| **Mutating / Exec** | `token issue\|attenuate\|revoke`, `agentpass issue\|attenuate\|mint-token`, `dpop keygen`, `gate exec` / `run`, `mcp shim`, `doctor --fix` | Generates keys/tokens/DPoP proofs, persists session revocations (`0600`), or executes allowlisted tools |

- **Exit Codes:** `0` ok | `1` runtime error | `2` usage/flag error (`CONJOINER_OUTPUT=json` for `UB-CLI-v2` JSON) | `10` DPoP, scope, revocation, ledger tamper, or policy denial (`UB-MCP-v1`).
- **Concurrency & Session Isolation (`$N=8$`)**: Set `CONJOINER_RUNTIME_DIR` for isolated key/revocation storage and `CONJOINER_SESSION_ID` (or `FABRIAL_SESSION_ID`) to scope `token revoke` to the current worktree (`--all-sessions` broadcasts globally). Set `CONJOINER_STRICT_MODE=1` to forbid `--allow-unbounded-ceiling`.

---

## 💡 Core Use Cases & Recipes

Every primary developer use case is backed by dedicated, copy-pasteable recipes in [**`docs/use-cases/`**](docs/use-cases/README.md):

| Use Case | Scenario & Quick Recipe | Full Guide |
| :--- | :--- | :--- |
| **Ephemeral DPoP Delegation** | Issue 30s TTL ML-DSA-87-bound capability tokens to subagents:<br/>`conjoiner token issue --scope "fs:read:/tmp/workspace" --ttl 30s` | [Guide](docs/use-cases/01-ephemeral-dpop-delegation.md) |
| **CNSA 2.0 ML-DSA-87 DPoP & TLS 1.3** | Use `kid`-compact `~6.4 KiB` ML-DSA-87 DPoP proofs, SHA-512 intent ledgers, and `SecP384r1MLKEM1024` egress TLS | [Guide](docs/use-cases/cnsa2-mldsa87-ca-and-dpop.md) |
| **Path-Restricted Attenuation** | Monotonically restrict subagent write capabilities to a subfolder:<br/>`conjoiner token attenuate --parent "$PARENT" --requested-scope "fs:read:./src/components"` | [Guide](docs/use-cases/02-path-restricted-attenuation.md) |
| **Cryptographic Intent Ledger** | Verify an immutable SHA-512 hash-chained ML-DSA-87 WAL offline (`exit 10` on tampering):<br/>`conjoiner ledger verify --file ~/.conjoiner/sessions/default.wal --json` | [Guide](docs/use-cases/03-cryptographic-intent-ledger.md) |
| **MCP Repo-Confinement & Shim** | Run fail-closed MCP STDIO shim (`TokenScope ∩ FlagScope`) and audit manifests:<br/>`conjoiner mcp shim --scope "tool:exec:git" --token "$TOKEN_JSON" -- <cmd>` | `pkg/containment` |
| **MCP Schema Pinning & OAuth SSRF Guard** | Pin canonical JCS `SHA-512` `tools/list` hashes and block OAuth discovery redirects / RFC 1918 / IMDS (`exit 10`):<br/>`conjoiner mcp pin --manifest ./tools.json --server-id fs-local --out ~/.conjoiner/mcp-pins.json` | `pkg/mcp` / `pkg/mcp/guard` |
| **In-App AI Blast-Radius Middleware** | Embed deterministic HTTP/MCP adapters (`WrapHTTPHandler`, `WrapMCPToolCall`), strict JSON decoding & 1-flip read-only kill-switches outside the LLM loop (`pkg/aiboundary`):<br/>`go test -race ./pkg/aiboundary/...` | [Guide](docs/use-cases/02-in-app-ai-blast-radius-middleware.md) |
| **UB-CLI-v2 Concept Explainers** | Progressive-disclosure local architecture explainers (`dpop`, `scope`, `blast-radius`, `kill-switch`, `mcp`):<br/>`conjoiner explain blast-radius --why` | [Guide](docs/use-cases/02-in-app-ai-blast-radius-middleware.md) |
| **MCP Shim `UB-MCP-v1` Errors & `BLPR-v1` SIR Lineage** | Proxy MCP servers via `conjoiner mcp shim` / `mcp-conjoiner-proxy` with `TokenScope ∩ FlagScope` attenuation, `FABRIAL_SESSION_ID` + `CONJOINER_SIR_ID` lineage propagation, and `ub-mcp-v1-error.schema.json` `CallToolResult` structured errors (`exit_code: 10`) on DPoP, scope, path containment, or taint denials:<br/>`conjoiner mcp shim --scope "tool:exec:read_file" --token "$CHILD_JSON" -- <cmd>` | [Guide](docs/use-cases/04-ub-mcp-v1-sir-lineage.md) |

### Securing Model Context Protocol (MCP) Tool Calls with Inode Confinement

To protect against agentic path traversal and symlink escapes (mitigating `GHSA-w42c-h7hr-f67p`), Conjoiner provides the `containment.StrictPathValidator` asserting that all requested tool call file paths strictly resolve within the canonical repository root:

```go
import "github.com/bonjoski/conjoiner/pkg/containment"

validator := containment.NewStrictPathValidator()
canonicalPath, err := validator.ValidatePath(workspaceRoot, requestedPath)
if err != nil {
    // Fails closed on dot-dot escapes, out-of-bounds symlinks, or parent directory races
    return nil, fmt.Errorf("tool call rejected by repo confinement: %w", err)
}
```

---

## SLSA Provenance & Verification

Conjoiner complies with the **SLSA v1.0** specification.

Verify provenance with GitHub CLI:
```bash
gh attestation verify conjoiner --repo bonjoski/conjoiner
```

Or verify offline using Soulcaster:
```bash
soulcaster verify --attestation conjoiner.intoto.jsonl bin/conjoiner
```

---

## Running Tests

```bash
go test -v ./...
```

---

## Policy Manifest (`PPMS v1`) & Delegated Validation (`EPVP v1`)

Inspect `conjoiner`'s canonical JSON policy manifest ([`policy.manifest.json`](policy.manifest.json)) or validate policy blocks fail-closed over `stdin` (zero `argv` secret leakage, zero interactive prompts):

```bash
# Emit canonical PPMS v1 policy manifest JSON
conjoiner policy manifest

# Validate an EPVP v1 policy envelope via stdin (exits 0 if valid, 1 if invalid)
echo '{"protocol_version":"1.0","tool":"conjoiner","policy":{"dpop_required":true,"monotonic_attenuation":true,"max_token_ttl_seconds":30}}' | conjoiner policy validate --stdin
```

Set `BONJOSKI_POLICY_CONJOINER` to enforce an EPVP policy block fail-closed at startup across all operational subcommands (exit `10` with redacted UB-CLI-v2 JSON on invalid or oversized `>64 KiB` policies, enforcing `max_token_ttl_seconds`, `max_delegation_depth`, and `allowed_mcp_tools` on `mcp shim`; `help`, `version`, `doctor`, and `policy manifest|validate` remain exempt).

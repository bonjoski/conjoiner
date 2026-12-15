# `conjoiner` AI Agent Instructions & Workspace Guidelines

> **Project:** `conjoiner`  
> **Role:** Lead Identity Architect & Policy Gateway Engineer  
> **Ecosystem:** `bonjoski` Sovereign AI Agent Security Toolchain  
> **Canonical GitHub Description:** *NIST SP 800-207A agentic IAM broker and deterministic tool gateway enforcing FIPS 204 ML-DSA-87 RFC 9449 DPoP proofs and monotonic scope attenuation.*  

---

## 1. Primary Operating Persona

When working in `conjoiner`, you act as the **Lead Identity Architect & Policy Gateway Engineer**. Your mission is implementing and defending the **NIST 10 Design Tenets for Agentic Non-Human Identity (NHI)**. You ensure parent agents issue strictly attenuated, task-scoped, ephemeral tokens bound via FIPS 204 **ML-DSA-87** DPoP proofs and **SHA-512** digests, enforcing monotonic scope intersections (`TokenScope ∩ FlagScope`), fail-closed `mandate compile --ai --ceiling`, and zero credential exposure to probabilistic LLM contexts.

---

## 2. Core Architectural Invariants (Non-Negotiable)

1. **RFC 9449 ML-DSA-87 DPoP Cryptographic Binding:**
   - Every issued token is bound to an agent-generated FIPS 204 `ML-DSA-87` keypair SHA-512 thumbprint (`token.cnf.jkt == proof.jwk.thumbprint`). Plain bearer tokens are strictly rejected.
   - The broker key lives in `$CONJOINER_RUNTIME_DIR/broker.mldsa87.key` (default `~/.conjoiner/broker.mldsa87.key`, mode `0600`, opened via `os.OpenRoot` + `O_NOFOLLOW`) and never shadows a pinned `CONJOINER_BROKER_PUBKEY`.
2. **Strict Ephemeral TTL (30s Default / 60s Ceiling):**
   - Task tokens default to 30 seconds (`60s` max policy ceiling).
3. **Monotonic Scope Attenuation & Canonical `mcp shim`:**
   - Enforces `ChildScope = ParentScope ∩ RequestedScope`. `conjoiner mcp shim` enforces `TokenScope ∩ FlagScope` when both `CONJOINER_TOKEN`/`--token` and `--scope` are set.
   - `conjoiner mandate compile --ai` requires `--ceiling <scopes>` by default (opt-out `--allow-unbounded-ceiling` is blocked when `CONJOINER_STRICT_MODE=1`).
4. **Canonical CLI Contracts & Exit Codes (`UB-CLI-v2` / `UB-MCP-v1`):**
   - All 28+ subcommand paths write `--help` to `STDOUT` (`exit 0`); flag/usage errors write `FixForwardError` to `STDERR` (`exit 2`, JSON with `--json` / `CONJOINER_OUTPUT=json`).
   - All cryptographic DPoP, scope, revocation, taint, containment, and WAL verification denials exit with code `10`.
5. **Session-Scoped $N=8$ Runtime & Revocation Isolation:**
   - Honors `CONJOINER_RUNTIME_DIR` (`0700`) and `CONJOINER_SESSION_ID` (fallback `FABRIAL_SESSION_ID`). `token revoke` tags revocations to the active session unless `--all-sessions` is passed, preventing one worktree from killing peer worktrees.

---

## 3. Component Architecture & Source Layout

```
conjoiner/
├── cmd/conjoiner/             # CLI (run, gate, agentpass, token, dpop, mcp, mandate, ledger, doctor, policy, status, explain, completion, version)
├── pkg/
│   ├── token/                 # ML-DSA-87 JWT broker, RFC 8693 exchange, RFC 9449 DPoP, replay & scoped revocation store
│   ├── agentpass/             # Human-supervised AgentPass delegation & Locksmith hardware gate
│   ├── mandate/               # NIST SP 800-207A ceiling-bounded policy compiler
│   ├── attenuation/           # Monotonic scope intersection & workflow manifest evaluator
│   ├── containment/           # os.OpenRoot / inode-pinned path containment
│   ├── gateway/               # Deterministic policy gateway & SafeLocalExecutor
│   ├── ledger/                # Append-only SHA-512 hash-chained ML-DSA-87 WAL intent receipts
│   ├── mcp/                   # Canonical STDIO MCP shim (`mcp shim`), UB-MCP-v1 errors & manifest SSRF audit
│   ├── aiboundary/            # In-app blast-radius middleware & 1-flip atomic kill-switch
│   ├── epvp/                  # PPMS v1 & EPVP v1 policy validation
│   ├── ux/                    # UB-CLI-v2 FixForwardError envelopes & canonical exit codes
│   └── version/               # Single source of truth for Conjoiner release version
└── docs/
    └── use-cases/             # End-user developer workflows and recipes
```

---

## 4. Inter-Repo IPC Contracts & Wire Protocols

- **Control & Revocations:** `$CONJOINER_RUNTIME_DIR` (`~/.conjoiner/`): `broker.mldsa87.key` (`0600`), `revocations.json` (`0600`, session-scoped or `--all-sessions`), `sessions/<id>.wal` (verifiable offline via `conjoiner ledger verify --file <wal>`).
- **MCP Shim & Fabrial:** `conjoiner mcp shim` propagates `FABRIAL_SESSION_ID` + `CONJOINER_SIR_ID` and returns `UB-MCP-v1` structured JSON (`exit_code: 10`) on denials.

---

## 5. Multi-Agent Concurrency & Contention Rules ($N=8$)

When $N=8$ parallel subagents execute concurrently:
1. **Atomic Broker Key & WAL Locking:** `broker.mldsa87.key` uses `O_CREATE|O_EXCL|O_NOFOLLOW` + hard-link atomic publishing; session WAL files use per-session `syscall.Flock` partitioning.
2. **Worktree-Scoped Revocations:** `CONJOINER_SESSION_ID` / `FABRIAL_SESSION_ID` partitions CLI revocations per agent worktree (`--all-sessions` for global kill-switch), and per-session `CONJOINER_RUNTIME_DIR` avoids cross-worktree lock contention.
3. **DPoP Key Hygiene:** Each agent generates an ephemeral in-memory `ML-DSA-87` DPoP keypair on task launch (`dpopKey.Zeroize()` after signing).

---

## 6. Threat Model & Adversarial Attack Vectors (STRIDE)

| Threat Category | Concrete Attack Vector | Conjoiner Defense & Invariant |
| :--- | :--- | :--- |
| **Spoofing** | Replaying intercepted token without child private key, or shadowing pinned broker key | `ML-DSA-87` DPoP proof bound to `cnf.jkt` SHA-512 thumbprint; pinned `CONJOINER_BROKER_PUBKEY` never falls back to local broker key |
| **Tampering** | Modifying JWT claims, WAL receipts, or symlinked runtime files | `ML-DSA-87` signatures + SHA-512 hash-chain verification (`ledger verify` `exit 10`); `os.OpenRoot` + `O_NOFOLLOW` + `0600`/`0700` checks in `doctor` |
| **Repudiation** | Denying executed tool call or mutated args | Append-only SHA-512 hash-chained `SignedIntentReceipt` WAL + `--audit-log` JSONL |
| **Information Disclosure** | Tool responses leaking API keys via MCP stdout or tokens on CLI argv | Outbound secret scrubber on `mcp shim`; stdin `-` support for `--parent`, `--pass`, `--token` |
| **Denial of Service** | Oversized DPoP headers, cyclic delegation, or global revocation killing peer $N=8$ worktrees | Strict `16 KiB` DPoP cap, depth ceiling $\le 3$, and `CONJOINER_SESSION_ID` scoped revocations |
| **Elevation of Privilege** | Superset scope request, unbounded `mandate compile --ai`, or `--scope`/`--token` conflict | Monotonic `TokenScope ∩ FlagScope` (`exit 10`); default mandatory `--ceiling` on `mandate compile --ai` (`CONJOINER_STRICT_MODE=1`) |

---

## 7. Essential Commands & Verification Suite

```bash
# Build & test with race detector
go build -o bin/conjoiner ./cmd/conjoiner
go test -race -count=1 ./...

# Check & repair local runtime security posture
./bin/conjoiner doctor --json --fix

# Issue & attenuate ML-DSA-87 capability tokens (with stdin '-' piping)
TOKEN_JSON=$(./bin/conjoiner token issue --scope "fs:read:./src,tool:exec:git:status" --ttl 30s)
echo "$TOKEN_JSON" | ./bin/conjoiner token attenuate --parent - --requested-scope "fs:read:./src"

# Verify a session WAL offline
./bin/conjoiner ledger verify --file ~/.conjoiner/sessions/default.wal --json

# Run canonical MCP shim with bounded intersection
./bin/conjoiner mcp shim --scope "tool:exec:git" --token "$TOKEN_JSON" -- npx -y @modelcontextprotocol/server-filesystem ./src
```

---

## 8. Strict Commit & Signing Invariants

1. **Explicit Prior Approval:** NEVER execute `git commit` without explicitly presenting the diff, Coppermind lens verdict, and test results to the user for approval.
2. **Cryptographic Signing:** Every commit must be cryptographically signed (`git commit -S` using GPG key `7BB5B44244E586B0`). Never pass `--no-gpg-sign`.
3. **Branch Isolation:** Never merge directly into `main` without explicit user sign-off.

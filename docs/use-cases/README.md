# 💡 Conjoiner End-User Use Cases & Recipes

> **Repository:** [`github.com/bonjoski/conjoiner`](https://github.com/bonjoski/conjoiner)  
> **Classification:** Developer Recipes & Task-Oriented Guides  
> **Source of Truth:** Authoritative Standard  

---

## Overview

**Conjoiner** is a deterministic Non-Human Identity (NHI) capability gateway and agentic IAM broker compliant with NIST SP 800-207A and NSA CNSA 2.0. It provides short-lived FIPS 204 **ML-DSA-87** DPoP delegation tokens, `SHA-512` cryptographically signed intent ledgers, and revocable capability attenuation for autonomous multi-agent swarms.

This directory provides task-oriented recipes for common agent delegation and capability restriction workflows.

---

## 📚 Recipe Catalog

| Recipe | Problem Addressed | Primary CLI Commands | Mechanism |
| :--- | :--- | :--- | :--- |
| **[01. Ephemeral DPoP Delegation](01-ephemeral-dpop-delegation.md)** | Issue short-lived (30s TTL) cryptographically bound capability tokens to autonomous subagents. | `conjoiner token issue --scope <scopes>` | RFC 9449 ML-DSA-87 DPoP |
| **[05. CNSA 2.0 ML-DSA-87 DPoP & Egress TLS](cnsa2-mldsa87-ca-and-dpop.md)** | Issue and verify post-quantum `ML-DSA-87` DPoP proofs (including `kid`-compact `~6.4 KiB` proofs), `SHA-512` SIR ledgers, and `SecP384r1MLKEM1024` egress TLS. | `conjoiner dpop keygen`, `conjoiner token issue` | FIPS 204 ML-DSA-87 & ML-KEM-1024 |
| **[02. Path-Restricted Attenuation](02-path-restricted-attenuation.md)** | Attenuate a broad workspace write capability down to a single scoped subdirectory. | `conjoiner token attenuate --token <tok>` | Revocable Attenuation |
| **[03. Cryptographic Intent Ledger](03-cryptographic-intent-ledger.md)** | Maintain and verify an append-only, tamper-evident audit log of all subagent tool invocations. | `conjoiner audit --verify` | Merkle Intent Ledger |
| **[04. `UB-MCP-v1` Subagent MCP Shim & `BLPR-v1` SIR Lineage](04-ub-mcp-v1-sir-lineage.md)** | Opt IDE/subagent MCP servers into `mcp-conjoiner-proxy` with ML-DSA-87 DPoP attenuation, `TokenScope ∩ FlagScope` enforcement, and `CONJOINER_SIR_ID` lineage. | `conjoiner mcp shim`, `mcp-conjoiner-proxy` | `TokenScope ∩ FlagScope` + `UB-MCP-v1` |
| **[05. In-App AI Blast-Radius Middleware](02-in-app-ai-blast-radius-middleware.md)** | Embed deterministic tool-call/budget ceilings, strict JSON validation, and a 1-flip read-only kill-switch outside the LLM loop (`Go` / `TS` / `Python`). | `pkg/aiboundary` (`BlastRadiusPolicy`) | In-Process Deterministic Guard |

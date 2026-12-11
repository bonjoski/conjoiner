# CNSA 2.0 Post-Quantum `ML-DSA-87` DPoP, Intent Ledgers & Egress TLS

> **Applies to:** `conjoiner v0.5.0+` (Go `1.27.4+` native `crypto/mldsa` + `crypto/tls`)  
> **Standards:** NIST FIPS 204 (`ML-DSA-87`), NIST FIPS 203 (`ML-KEM-1024`), FIPS 180-4 (`SHA-512`), IETF RFC 9449 (DPoP), NIST SP 800-207A

---

## Overview

Starting in `v0.5.0`, Conjoiner uses native Go stdlib **FIPS 204 `ML-DSA-87`** (`2,592 B` public key, `4,627 B` signature, `32 B` private seed), **`SHA-512` / `HMAC-SHA512`**, and **TLS 1.3 `SecP384r1MLKEM1024` / `MLKEM1024`** across its entire local IAM surface:

- **Broker Root Key (`~/.conjoiner/broker.mldsa87.key` or `CONJOINER_ROOT_KEY`):** 32-byte `ML-DSA-87` seed persisted at `0600` and zeroized in memory immediately after instantiation.
- **TaskTokens & AgentPass JWTs:** Signed with `"alg": "ML-DSA-87"`, capped at `16 KiB`, rejecting embedded line breaks and algorithm downgrade attempts fail-closed.
- **RFC 9449 DPoP Proofs (Embedded AKP JWK & `kid`-Compact Mode):**
  - Standard mode embeds `{"kty":"AKP","alg":"ML-DSA-87","pub":"..."}` (`~9.8 KiB`).
  - High-throughput HTTP mode uses `DPoPKey.CreateCompactProof(...)` with `"kid": "<sha512-jwk-thumbprint>"` resolved via `DPoPKeyResolver` (`MemoryDPoPKeyRegistry`), keeping proofs at **`~6.4 KiB`** (well below `MaxDPoPHeaderBytes = 16 KiB`).
- **Sharded Replay Cache (`pkg/token/replay.go`):** Stores fixed 64-byte `SHA-512(jti)` digests across 16 bounded shards to cap memory under concurrent subagent bursts.
- **Cryptographic Intent Ledger (`pkg/ledger`):** `ML-DSA-87` Signed Intent Receipts (`conjoiner:sir:v3`) and Cryptographic Rejection Proofs (`conjoiner:crp:v3`) chained with 128-hex `SHA-512` digests.
- **Egress Guard Transport (`pkg/mcp/guard`):** Enforces `tls.VersionTLS13` with `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}`.

---

## Quick Walkthrough

### 1. Generate an Ephemeral `ML-DSA-87` DPoP Keypair
```bash
conjoiner dpop keygen
# Outputs {"alg":"ML-DSA-87","kty":"AKP","pub":"...","thumbprint":"<base64url-sha512>"}
```

### 2. Issue & Attenuate a 30-Second `ML-DSA-87` TaskToken
```bash
TOKEN_JSON=$(conjoiner token issue \
  --scope "fs:read:/tmp/workspace,tool:exec:git:status" \
  --ttl 30s)

conjoiner token attenuate \
  --parent "$TOKEN_JSON" \
  --requested-scope "fs:read:/tmp/workspace/src"
```

### 3. Verify `kid`-Compact (`~6.4 KiB`) DPoP in Go
```go
dpopKey, _ := token.GenerateDPoPKey()
registry := token.NewMemoryDPoPKeyRegistry()
kid, _ := registry.Register(dpopKey.PublicKey)

compactProof, _ := dpopKey.CreateCompactProof("EXEC", "tool://git", signedToken, sessionNonce)
payload, jwk, err := token.ValidateProofWithKeyResolver(
    compactProof, "EXEC", "tool://git", signedToken, sessionNonce,
    30*time.Second, replayCache, time.Now().UTC(), registry,
)
// jwk.Thumbprint() == kid; len(compactProof) ~ 6.4 KiB <= token.MaxDPoPHeaderBytes (16 KiB)
```

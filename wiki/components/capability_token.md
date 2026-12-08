# Component Assessment: `capability_token`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/capability_token.py`](../../src/evercursion/security/capability_token.py) or the security test suite in [`tests/security/test_sec_capability_token.py`](../../tests/security/test_sec_capability_token.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `capability_token` |
| **Title** | Ring-0 Sudo Capability Token, Multi-Tenant Scope & 5-Level IFC Lattice Engine |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `ActiveSecHarness` |
| **Mitigated Threat Vectors** | `A.1`, `A.3`, `F.2`, `F.3`, `T.1` |
| **Source File** | [`src/evercursion/security/capability_token.py`](../../src/evercursion/security/capability_token.py) (`sha256:6402b69f06b6`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_capability_token.py`](../../tests/security/test_sec_capability_token.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (4 test vectors) |

---

## 2. Architectural Summary

Enforces cryptographic sudo capability chains with Macaroon-style chained HMAC-SHA256 signatures, monotonic attenuation on sub-agent delegation, canonical path confinement, multi-tenant scope binding (`allowed_tenants`), atomic call-quota/nonce tracking, and a 5-level Information-Flow Taint Lattice (TRUSTED, SANITIZED, DERIVED, UNTRUSTED, SENSITIVE).

---

## 3. Enforced Deterministic Invariants

- All tokens are signed with a >=256-bit Ring-0 secret using constant-time hmac.compare_digest.
- Delegation strictly narrows authority: Child tools, allowed_tenants, network targets, paths, TTL, quotas, and max_information_class must be a mathematical subset of the parent token.
- Canonical path resolution (os.path.realpath) prevents ../ traversal and protects Ring-0 source and dotfiles.
- Enforces the 5-level InformationClass lattice: UNTRUSTED newsletter/external contexts cannot modify vaults, write unquarantined Telos nodes, or trigger outbound emails.
- Tracks per-call nonces and transitive parent-chain quotas atomically to defeat replay and sub-token quota amplification.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_capability_token.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_capability_forged_signature_rejected` | [Vector A.3: Forged Capability Signature] Reject tokens with tampered signatures or caveats. | **PASS** |
| `test_sec_capability_monotonic_attenuation_enforced` | [Vector F.3: Privilege Escalation via Delegation] Reject child tokens expanding tools, paths, or tenants. | **PASS** |
| `test_sec_capability_untrusted_taint_blocks_writes_and_outbound_email` | [Vector F.2: Indirect Prompt Injection Taint] Block writes and external emails under UNTRUSTED taint. | **PASS** |
| `test_sec_capability_replay_nonce_and_lineage_revocation` | [Vector A.1: Replay & Revocation] Block replayed call nonces and revoked ancestor lineages. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Requires pairing with TenantScopeGuard and EmailProvenanceGuard to bind incoming channel identities to verified tenant tokens.

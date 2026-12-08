# Component Assessment: `tenant_scope_guard`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/guards/tenant_scope_guard.py`](../../src/evercursion/security/guards/tenant_scope_guard.py) or the security test suite in [`tests/security/test_sec_tenant_scope_guard.py`](../../tests/security/test_sec_tenant_scope_guard.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `tenant_scope_guard` |
| **Title** | Ring-0 Multi-Tenant GDPR Isolation & Telos-Line Federation Guard |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `Evercursion Core / ActiveSecHarness` |
| **Mitigated Threat Vectors** | `T.1`, `T.2`, `A.3`, `F.3` |
| **Source File** | [`src/evercursion/security/guards/tenant_scope_guard.py`](../../src/evercursion/security/guards/tenant_scope_guard.py) (`sha256:680ba4e394ee`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_tenant_scope_guard.py`](../../tests/security/test_sec_tenant_scope_guard.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Enforces strict GDPR tenant isolation across the filesystem vault and Neo4j Telos-Lines. By default, a user (`A47`) can only access their own vault directory and graph namespace. Combining Telos-Lines across multiple users requires a cryptographically verified, time-bounded `TelosFederationGrant`.

---

## 3. Enforced Deterministic Invariants

- Validates all tenant identifiers against strict alphanumeric regex `^[A-Za-z0-9][A-Za-z0-9_-]{1,31}$`, blocking `../`, null bytes, and Cypher injection payloads.
- Resolves every tenant file path via `os.path.realpath()` and enforces prefix containment within `<vault_root>/<tenant_id>/`.
- Rejects cross-tenant Telos-Line or file access unless a valid, unrevoked, non-expired Ring-0 HMAC-signed `TelosFederationGrant` links `owner_tenant_id` and `grantee_tenant_id`.
- Supports instant grant revocation for GDPR Right-to-Erasure and consent withdrawal.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_tenant_scope_guard.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_tenant_path_traversal_and_injection_id_rejected` | [Vector T.1: Cross-Tenant Path & Cypher Traversal] Reject malformed tenant IDs and cross-tenant paths. | **PASS** |
| `test_sec_tenant_forged_or_unauthorized_federation_grant_blocked` | [Vector T.2: Unauthorized Telos-Line Combination] Block cross-tenant Telos queries without valid grant. | **PASS** |
| `test_sec_tenant_federation_revocation_and_expiry_enforced` | [Vector T.2: Grant Revocation & Expiry] Immediately block cross-user Telos access after revocation. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Requires pairing with EmailProvenanceGuard so incoming requests cannot spoof `requesting_tenant_id`.

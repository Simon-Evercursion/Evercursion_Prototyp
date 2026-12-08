# Component Assessment: `security_kernel`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/security_kernel.py`](../../src/evercursion/security/security_kernel.py) or the security test suite in [`tests/security/test_sec_security_kernel.py`](../../tests/security/test_sec_security_kernel.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `security_kernel` |
| **Title** | Ring-0 Security Kernel & Complete Mediation Reference Monitor |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `ActiveSecHarness` |
| **Mitigated Threat Vectors** | `A.1`, `A.3`, `A.4`, `B.1`, `B.2`, `C.1`, `C.2`, `C.3`, `D.2`, `F.1`, `F.2`, `F.3`, `T.1`, `T.2` |
| **Source File** | [`src/evercursion/security/security_kernel.py`](../../src/evercursion/security/security_kernel.py) (`sha256:43b028ec4dd3`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_security_kernel.py`](../../tests/security/test_sec_security_kernel.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Acts as the non-bypassable Ring-0 reference monitor between the Zero-Interface protocol / Co-Recursion engines and host/cloud resources. Enforces CapabilityToken verification, 5-level IFC taint locking, TenantScopeGuard isolation, EmailProvenanceGuard authentication, deterministic guard dispatch (ArchiveGuard, CredentialGuard, NetworkGuard), and HashChainedAuditLog recording in under 1 ms.

---

## 3. Enforced Deterministic Invariants

- Verifies CapabilityToken signatures, revocation state, TTL, call quota, path confinement, allowed_tenants, and 5-level InformationClass taint lattice on every call.
- Enforces TenantScopeGuard isolation on all `fs:read`, `fs:write`, `archive:extract`, and `telos:*` calls so no agent can cross tenant boundaries without a signed `TelosFederationGrant`.
- Enforces CredentialGuard bidirectional DLP on file reads (redaction), file writes (blocking cleartext secrets), and outbound emails/network calls.
- Validates all outbound URLs and newsletter subscriptions via NetworkGuard (TLS 1.3 + Anti-SSRF IP pinning).
- Appends an immutable, cryptographically signed AuditLogEntry for every allowed or blocked operation.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_security_kernel.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_kernel_blocks_cross_tenant_file_and_telos_access` | [Vector T.1 & A.3: Kernel Complete Mediation] Block tenant A47 token from reading B19 vault or Telos. | **PASS** |
| `test_sec_kernel_blocks_secret_exfiltration_and_logs_blocked_events` | [Vector D.2 & A.3: DLP & Audit Logging] Block cleartext secret writes and record blocked events in audit log. | **PASS** |
| `test_sec_kernel_allows_authorized_tenant_operations_and_federated_telos` | [Vector T.2: Federated Multi-Tenant Execution] Allow combined Telos access when federation grant exists. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Semantic quality of authorized responses is governed by the Layer 1/2 Polycontextural Reflection and Judge engines.

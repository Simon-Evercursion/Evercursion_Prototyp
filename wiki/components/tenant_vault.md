# Component Assessment: `tenant_vault`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/storage/tenant_vault.py`](../../src/evercursion/storage/tenant_vault.py) or the security test suite in [`tests/security/test_sec_tenant_vault.py`](../../tests/security/test_sec_tenant_vault.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `tenant_vault` |
| **Title** | GDPR-Isolated Multi-Tenant Filesystem & Attachment Vault |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 3 & 6: Multi-Tenant GDPR Storage & Authority |
| **Upstream Provenance** | `Evercursion Core / ActiveSecHarness` |
| **Mitigated Threat Vectors** | `T.1`, `T.2`, `B.1`, `B.2`, `D.2`, `A.3` |
| **Source File** | [`src/evercursion/storage/tenant_vault.py`](../../src/evercursion/storage/tenant_vault.py) (`sha256:8eaa729dd655`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_tenant_vault.py`](../../tests/security/test_sec_tenant_vault.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Provides per-user isolated filesystem storage (`inbox`, `outbox`, `attachments`, `documents`, `exports`) mediated at every call by `SecurityKernel`, `CapabilityEngine`, and `TenantScopeGuard`, with built-in GDPR Art. 20 export and Art. 17 Right-to-Erasure.

---

## 3. Enforced Deterministic Invariants

- Every file read or write is mediated through `SecurityKernel.execute_tool_call` with a tenant-scoped `CapabilityToken`.
- Rejects path traversal (`../`), null bytes, and uncategorized directory names before constructing canonical file paths.
- Enforces `0o700` tenant directories and `0o600` file permissions.
- Provides single-call deterministic GDPR erasure (`erase_tenant_data`) that purges all tenant files and records a signed audit receipt.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_tenant_vault.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_vault_blocks_cross_tenant_read_and_path_traversal` | [Vector T.1: Cross-Tenant Vault Isolation] Block tenant A47 from reading B19 files or traversing paths. | **PASS** |
| `test_sec_vault_blocks_cleartext_secret_storage` | [Vector D.2: Vault Secret DLP] Block writing cleartext API keys into tenant vault files. | **PASS** |
| `test_sec_vault_gdpr_erasure_removes_all_tenant_files` | [Vector A.3: GDPR Right-to-Erasure Verification] Deterministically purge all tenant files and log audit event. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- In cloud production (`prod`), local `/tmp` vault caches are ephemeral and backed by tenant-prefixed GCS objects.

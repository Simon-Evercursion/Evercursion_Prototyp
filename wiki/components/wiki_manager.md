# Component Assessment: `wiki_manager`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/wiki_manager.py`](../../src/evercursion/security/wiki_manager.py) or the security test suite in [`tests/security/test_sec_wiki_manager.py`](../../tests/security/test_sec_wiki_manager.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `wiki_manager` |
| **Title** | Ring-0 Karpathy Architecture & Security Wiki Compiler |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority & Living Karpathy Wiki |
| **Upstream Provenance** | `ActiveSecHarness` |
| **Mitigated Threat Vectors** | `A.1`, `A.3`, `B.4`, `F.3` |
| **Source File** | [`src/evercursion/security/wiki_manager.py`](../../src/evercursion/security/wiki_manager.py) (`sha256:40d05229db46`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_wiki_manager.py`](../../tests/security/test_sec_wiki_manager.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Maintains Andrej Karpathy's Living Architecture & Security Wiki across `evercursionProto`. Performs static Python AST safety and Trojan Source auditing across all registered `SecureComponent` modules, verifies SHA-256 digests against `wiki/SECURITY_LEDGER.md`, executes component security test suites, and compiles `wiki/INDEX.md`, `wiki/SECURITY_LEDGER.md`, `wiki/ARCHITECTURE_LEDGER.md`, `wiki/personas/CATALOG.md`, and `wiki/components/*.md`.

---

## 3. Enforced Deterministic Invariants

- Statically scans every component AST for forbidden unsafe calls (`eval`, `exec`, `extractall`, `system`, `popen`, `shell=True`, `pickle`, `marshal`) and Trojan Source Unicode characters.
- Confines all wiki file writes strictly within the canonical repository root (`os.path.realpath`) and rejects symlinked wiki targets.
- Detects unauthorized component source modifications by comparing live SHA-256 digests against pinned ledger fingerprints.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_wiki_manager.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_wiki_ast_auditor_blocks_forbidden_primitives_and_trojan_unicode` | [Vector A.1 & B.4: Static AST & Trojan Source Audit] Detect eval, shell=True, pickle, and Trojan Unicode. | **PASS** |
| `test_sec_wiki_manager_rejects_escaping_or_symlinked_wiki_dir` | [Vector A.3: Wiki Directory Confinement] Reject wiki_dir outside repo_root or symlinked targets. | **PASS** |
| `test_sec_wiki_manager_detects_component_hash_tampering` | [Vector A.3: Component Source Hash Pinning] Raise WikiSecurityError when expected SHA-256 mismatches live code. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Static AST analysis inspects syntactic call nodes within registered Python files; dynamic mediation is enforced at runtime by `SecurityKernel`.

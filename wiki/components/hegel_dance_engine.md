# Component Assessment: `hegel_dance_engine`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/corecursion/hegel_dance_engine.py`](../../src/evercursion/corecursion/hegel_dance_engine.py) or the security test suite in [`tests/security/test_sec_hegel_dance_engine.py`](../../tests/security/test_sec_hegel_dance_engine.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `hegel_dance_engine` |
| **Title** | Layer 1B Structural Hegelian Gasket & Negation Dance Engine |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 1: Dialectical Reflection & Negation Dance (G.W.F. Hegel) |
| **Upstream Provenance** | `telosLines` |
| **Mitigated Threat Vectors** | `A.1`, `D.2`, `F.2` |
| **Source File** | [`src/evercursion/corecursion/hegel_dance_engine.py`](../../src/evercursion/corecursion/hegel_dance_engine.py) (`sha256:fecffd044ff6`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_hegel_dance_engine.py`](../../tests/security/test_sec_hegel_dance_engine.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (2 test vectors) |

---

## 2. Architectural Summary

Executes G.W.F. Hegel's Being (`uebergangWesen`), Essence (`wechselwirkung`), and Concept (`idee`) reflection gasket and the Negation Dance sibling tournament with strict per-sphere depth caps (`1 <= C <= 3`) and DLP-scrubbed model calls.

---

## 3. Enforced Deterministic Invariants

- Enforces per-sphere depth bounds (`1 <= depth <= MAX_SPHERE_DEPTH=3`) across Being, Essence, and Concept.
- Builds Negation Dance counter-considerations strictly from the corner texts of failing spheres (never from terminal outputs).
- Routes all LLM calls through `ModelGateway` (`answerer` and `meta_judge`).

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_hegel_dance_engine.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_hegel_dance_depth_bounds_enforced` | [Vector A.1: Gasket Depth Cap] Reject base_depth outside [1, MAX_SPHERE_DEPTH]. | **PASS** |
| `test_sec_hegel_dance_executes_counter_negation_on_wider` | [Vector F.2: Dialectical Counter-Determination] Verify Negation Dance injects counter-considerations and selects winning branch. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Wider Negation Dance executes an extra B1E1C1 sibling pass plus diagnosis when 2 negative poles are present.

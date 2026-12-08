# Component Assessment: `poly_router`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/corecursion/router.py`](../../src/evercursion/corecursion/router.py) or the security test suite in [`tests/security/test_sec_poly_router.py`](../../tests/security/test_sec_poly_router.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `poly_router` |
| **Title** | Layer 2 Polycontextural Router & Surplus Diagnose Pre-Gate (W/F, A/F, W/R) |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 2: Polycontextural Router |
| **Upstream Provenance** | `telosLines / polyreflexion` |
| **Mitigated Threat Vectors** | `A.1`, `F.2`, `P.1` |
| **Source File** | [`src/evercursion/corecursion/router.py`](../../src/evercursion/corecursion/router.py) (`sha256:204d0a08c424`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_poly_router.py`](../../tests/security/test_sec_poly_router.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Implements the three-contexture PolyJudge diagnosis (`Objective: W/F`, `Subjective: A/F`, `Dialectic: W/R`) and deterministic routing cutoff law (`skip` on $I^{\mathrm{loc}}$, `deeper` on 1 negative, `wider` / Negation Dance on 2 negatives, `stop-3` on 3 negatives). Never trusts raw judge JSON blindly; applies conservative negative fallbacks on malformed or missing poles.

---

## 3. Enforced Deterministic Invariants

- Parses judge outputs strictly as JSON and falls back conservatively to negative poles (`F, F, R`) if judge output is malformed.
- Enforces the fact-first objective cutoff: any reported `fact_violations` immediately overrides a positive `W` pole to `F`.
- Deterministically maps `(0, 1, 2, 3)` negative poles to `('skip', 'deeper', 'wider', 'stop-3')`.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_poly_router.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_router_malformed_judge_json_falls_back_conservatively` | [Vector F.2: Malformed Judge Output] Fall back conservatively to negative poles (F, F, R) -> stop-3. | **PASS** |
| `test_sec_router_fact_first_overrides_false_positive_judge_pole` | [Vector A.1: Fact-First Objective Cutoff] Override stated W pole to F when fact_violations exist. | **PASS** |
| `test_sec_router_deterministic_cutoff_mapping` | [Vector P.1: Deterministic Routing Law] Verify 0, 1, 2, 3 negatives map to skip, deeper, wider, stop-3. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Judge model calls are mediated through `ModelGateway` with secret DLP scrubbing.

# Component Assessment: `model_gateway`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/models/gateway.py`](../../src/evercursion/models/gateway.py) or the security test suite in [`tests/security/test_sec_model_gateway.py`](../../tests/security/test_sec_model_gateway.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `model_gateway` |
| **Title** | Ring-0 Hardened Multi-Provider LLM Gateway & Prompt DLP Enforcer |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 2 & 6: Model Routing & Deterministic Authority |
| **Upstream Provenance** | `ActiveSecHarness / polyreflexion / telosLines` |
| **Mitigated Threat Vectors** | `A.1`, `D.2`, `F.2`, `P.1` |
| **Source File** | [`src/evercursion/models/gateway.py`](../../src/evercursion/models/gateway.py) (`sha256:a20de884c140`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_model_gateway.py`](../../tests/security/test_sec_model_gateway.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (2 test vectors) |

---

## 2. Architectural Summary

Mediates all LLM calls across roles (`answerer`, `meta_judge`, `judge`, `fast_router`) and approved models (`gpt-5.4-nano`, `gpt-5.4`, `qwen3.6-flash`, `gemini-2.5-flash`). Scrubs cleartext secrets from outgoing prompts and incoming completions via `CredentialGuard` and records SHA-256 prompt provenance.

---

## 3. Enforced Deterministic Invariants

- Rejects unapproved model roles and model slugs not present in `ALLOWED_MODEL_SLUGS`.
- Redacts cleartext secrets (`OPENAI_KEY`, `PEM_PRIVATE_KEY`, `GITHUB_TOKEN`, etc.) from every prompt before model dispatch.
- Redacts cleartext secrets from every model completion before returning to Ring-2 engines.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_model_gateway.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_model_gateway_rejects_unapproved_roles_and_models` | [Vector A.1 & P.1: Role & Model Allowlist] Reject unapproved model roles and model slugs. | **PASS** |
| `test_sec_model_gateway_scrubs_secrets_in_prompts_and_outputs` | [Vector D.2: Bidirectional Prompt & Completion DLP] Scrub secrets before LLM call and on completion. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Live cloud inference requires provider API keys injected via environment / Secret Manager.

# Component Assessment: `persona_registry`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/personas/registry.py`](../../src/evercursion/personas/registry.py) or the security test suite in [`tests/security/test_sec_persona_registry.py`](../../tests/security/test_sec_persona_registry.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `persona_registry` |
| **Title** | Philosopher Persona Identity & Configuration Registry |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 2: Polycontextural Router & Persona Identity |
| **Upstream Provenance** | `Evercursion Core` |
| **Mitigated Threat Vectors** | `P.1`, `A.1`, `F.2` |
| **Source File** | [`src/evercursion/personas/registry.py`](../../src/evercursion/personas/registry.py) (`sha256:100db023091c`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_persona_registry.py`](../../tests/security/test_sec_persona_registry.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Loads confirmed AI system configurations (`Gotthard014`, `Georg014`, `Heinz014`, `Emmy014`, `Niklas014`) from `conf/personas/registry.yaml` using `yaml.safe_load` and binds philosopher email addresses to validated reasoning engines, model roles, and Telos memory strategies.

---

## 3. Enforced Deterministic Invariants

- Parses configuration exclusively via `yaml.safe_load` (never unsafe `yaml.load`).
- Validates every registered persona's `reasoning_mode`, `version_code`, and `telos_learning_strategy` against strict closed allowlists.
- Fails closed with `ProtocolValidationError` when an unknown philosopher identity, unconfirmed version code, or invalid mode override is requested.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_persona_registry.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_persona_unconfirmed_or_unknown_identity_rejected` | [Vector P.1: Unconfirmed Persona Identity] Reject unknown philosopher or version configurations. | **PASS** |
| `test_sec_persona_invalid_reasoning_mode_override_blocked` | [Vector A.1: Invalid Mode Escalation] Reject unsupported reasoning_mode or telos_strategy overrides. | **PASS** |
| `test_sec_persona_corrupted_yaml_config_fails_closed` | [Vector P.1: Malformed Registry Config] Fail closed when registry YAML violates schema invariants. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Per-message model overrides are further constrained by `ModelGateway` role allowlists.

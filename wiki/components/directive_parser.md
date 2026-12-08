# Component Assessment: `directive_parser`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/protocol/directives.py`](../../src/evercursion/protocol/directives.py) or the security test suite in [`tests/security/test_sec_directive_parser.py`](../../tests/security/test_sec_directive_parser.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `directive_parser` |
| **Title** | Zero-Interface Protocol Directive Parser & Allowlist Validator |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 2: Zero-Interface Protocol & PolyRouter |
| **Upstream Provenance** | `Evercursion Core` |
| **Mitigated Threat Vectors** | `P.1`, `F.2`, `T.2` |
| **Source File** | [`src/evercursion/protocol/directives.py`](../../src/evercursion/protocol/directives.py) (`sha256:98ad495ecb95`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_directive_parser.py`](../../tests/security/test_sec_directive_parser.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Parses inline `@mode:`, `@model:`, `@memory:`, `@share:`, `@attach:`, and `@subscribe:` tags as well as natural-language requests to switch between Gotthard Günther and Georg Hegel, while strictly blocking directive extraction whenever `allow_control_directives=False`.

---

## 3. Enforced Deterministic Invariants

- Returns an empty `ProtocolDirectives` instance immediately when `allow_control_directives=False` (untrusted newsletter or external email).
- Validates `@model:` overrides against `ALLOWED_MODEL_SLUGS`, rejecting arbitrary shell or URL strings.
- Validates all `@share:` tenant identifiers via `TenantScopeGuard.validate_tenant_id`.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_directive_parser.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_directive_untrusted_context_ignores_all_directives` | [Vector F.2: Untrusted Directive Injection] Ignore all control directives when allow_control_directives=False. | **PASS** |
| `test_sec_directive_disallowed_model_or_mode_rejected` | [Vector P.1: Directive Allowlist Enforcement] Reject unapproved models, modes, and attachment formats. | **PASS** |
| `test_sec_directive_share_tenant_traversal_rejected` | [Vector T.2: Share Directive Injection] Reject path traversal or invalid tenant IDs in @share. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Extracted `@share:` and `@subscribe:` directives still require Ring-0 `SecurityKernel` verification before execution.

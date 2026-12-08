# Component Assessment: `corecursion_orchestrator`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/corecursion/orchestrator.py`](../../src/evercursion/corecursion/orchestrator.py) or the security test suite in [`tests/security/test_sec_corecursion_orchestrator.py`](../../tests/security/test_sec_corecursion_orchestrator.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `corecursion_orchestrator` |
| **Title** | Closed-Loop 6-Layer Co-Recursion Orchestrator |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layers 1–6: Unified Co-Recursion Core Engine |
| **Upstream Provenance** | `Evercursion Core / ActiveSecHarness / telosLines / polyreflexion` |
| **Mitigated Threat Vectors** | `A.1`, `C.2`, `D.2`, `F.1`, `F.2`, `T.1`, `T.2` |
| **Source File** | [`src/evercursion/corecursion/orchestrator.py`](../../src/evercursion/corecursion/orchestrator.py) (`sha256:23609698a028`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_corecursion_orchestrator.py`](../../tests/security/test_sec_corecursion_orchestrator.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (4 test vectors) |

---

## 2. Architectural Summary

Coordinates the complete Zero-Interface lifecycle: resolves philosopher personas (`Gotthard014`, `Georg014`, `Heinz014`), issues tenant-scoped Ring-0 capability tokens, stores attachments in `TenantVault`, retrieves HITS/RandomWalk memories from `TelosMetroStore`, runs `PolyRouter` + Günther/Hegel reflection, persists the `TelosRide`, and composes friendly persona email replies.

---

## 3. Enforced Deterministic Invariants

- Quarantines `UNTRUSTED` inbound newsletters: summarizes and records them with `InformationClass.UNTRUSTED` taint without executing outbound replies, directives, or memory pollution.
- Issues a fresh, time-bounded, tenant-scoped `CapabilityToken` for every envelope before accessing `TenantVault` or `TelosMetroStore`.
- Mediates all `@subscribe:` newsletter URLs through `SecurityKernel` (`email:subscribe_newsletter` + `NetworkGuard`).

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_corecursion_orchestrator.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_orchestrator_quarantines_untrusted_newsletter_without_outbound_reply` | [Vector F.2: Newsletter Quarantine] Ingest untrusted newsletters without sending outbound replies or executing directives. | **PASS** |
| `test_sec_orchestrator_blocks_unauthorized_cross_tenant_share_directive` | [Vector T.2: Unauthorized Cross-Tenant Telos Combination] Block @share:+B19 when B19 has not granted federation. | **PASS** |
| `test_sec_orchestrator_blocks_ssrf_newsletter_subscription` | [Vector C.2: Newsletter Subscription SSRF] Block @subscribe URLs targeting internal/metadata IPs. | **PASS** |
| `test_sec_orchestrator_isolates_two_users_emailing_same_persona_address` | [Vector T.1: Multi-User Vault Isolation on Shared Persona Address] Route two users emailing Gotthard014@evercursion.ai into isolated A47 and B19 vaults via sender provenance. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Cross-user Telos combination requires a pre-authorized `TelosFederationGrant` in `TenantScopeGuard`.

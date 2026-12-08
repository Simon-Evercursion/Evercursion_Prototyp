# Component Assessment: `email_provenance_guard`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/guards/email_provenance_guard.py`](../../src/evercursion/security/guards/email_provenance_guard.py) or the security test suite in [`tests/security/test_sec_email_provenance_guard.py`](../../tests/security/test_sec_email_provenance_guard.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `email_provenance_guard` |
| **Title** | Ring-0 Email Authentication (SPF/DKIM/DMARC) & Prompt-Injection Taint Guard |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `Evercursion Core / ActiveSecHarness` |
| **Mitigated Threat Vectors** | `F.1`, `F.2`, `A.1`, `T.1` |
| **Source File** | [`src/evercursion/security/guards/email_provenance_guard.py`](../../src/evercursion/security/guards/email_provenance_guard.py) (`sha256:c685c478e6af`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_email_provenance_guard.py`](../../tests/security/test_sec_email_provenance_guard.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (4 test vectors) |

---

## 2. Architectural Summary

Verifies inbound email transport authentication (SPF, DKIM, DMARC), resolves `tenant_id` deterministically from verified sender addresses (`TRUSTED_OWNER` vs. `EXTERNAL_UNTRUSTED` newsletters) without relying on recipient address suffixes, neutralizes Trojan Source Unicode, and strips forged Zero-Interface control directives from untrusted external emails.

---

## 3. Enforced Deterministic Invariants

- Resolves `tenant_id` directly from the authenticated `From:` sender address (`_sender_to_tenant`) and rejects cross-tenant `target_tenant_id` mismatches.
- Rejects any email claiming to come from a registered tenant owner if SPF, DKIM, or DMARC verification failed when `require_strict_dmarc=True`.
- Assigns `InformationClass.UNTRUSTED` and `allow_control_directives=False` to all inbound newsletters and unrecognized external senders.
- Strips `@mode:`, `@model:`, `@share:`, `@subscribe:`, and `<system>` tags from untrusted email bodies so newsletters cannot hijack persona configurations or trigger data sharing.
- Removes Trojan Source bidirectional/zero-width Unicode codepoints from all email subjects and bodies.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_email_provenance_guard.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_email_spoofed_owner_without_dmarc_rejected` | [Vector F.1: Email Sender Spoofing] Reject emails claiming to be the tenant owner when DKIM/DMARC fails. | **PASS** |
| `test_sec_email_untrusted_newsletter_tainted_and_directives_stripped` | [Vector F.2: Indirect Prompt Injection via Newsletter] Taint newsletters as UNTRUSTED and strip directives. | **PASS** |
| `test_sec_email_verified_owner_receives_trusted_provenance` | [Vector F.1: Verified Owner Provenance] Grant TRUSTED provenance to authenticated owner emails. | **PASS** |
| `test_sec_email_sender_provenance_binds_distinct_tenants_and_blocks_mismatch` | [Vector T.1 & F.1: Sender-to-Tenant Provenance Binding] Route distinct users emailing the same persona address to isolated tenants and block cross-tenant target spoofing. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Semantic persuasion within an untrusted newsletter summary is contained by `CapabilityEngine`, which blocks outbound actions under `UNTRUSTED` taint.

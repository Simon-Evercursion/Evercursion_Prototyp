# Component Assessment: `email_channel_adapter`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/protocol/channels/email_adapter.py`](../../src/evercursion/protocol/channels/email_adapter.py) or the security test suite in [`tests/security/test_sec_email_channel_adapter.py`](../../tests/security/test_sec_email_channel_adapter.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `email_channel_adapter` |
| **Title** | Zero-Interface RFC 5322 Email, Attachment Quarantine & Newsletter Adapter |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 2: Zero-Interface Protocol Adapter |
| **Upstream Provenance** | `Evercursion Core / ActiveSecHarness` |
| **Mitigated Threat Vectors** | `B.1`, `B.2`, `C.1`, `C.2`, `D.2`, `F.1`, `F.2`, `P.1` |
| **Source File** | [`src/evercursion/protocol/channels/email_adapter.py`](../../src/evercursion/protocol/channels/email_adapter.py) (`sha256:646da35c6a63`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_email_channel_adapter.py`](../../tests/security/test_sec_email_channel_adapter.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (4 test vectors) |

---

## 2. Architectural Summary

Translates inbound and outbound RFC 5322 MIME emails into `EvercursionEnvelope` objects. Enforces SPF/DKIM/DMARC provenance via `EmailProvenanceGuard`, quarantines and scans `.zip` attachments with `ArchiveGuard`, prevents SMTP header CRLF injection, enforces outbound DLP via `CredentialGuard`, and validates newsletter subscription URLs via `NetworkGuard`.

---

## 3. Enforced Deterministic Invariants

- Rejects CR/LF characters in email subjects, sender addresses, and recipient headers to defeat SMTP header injection.
- Passes every inbound email through `EmailProvenanceGuard.inspect_inbound_email` before extracting directives.
- Quarantines `.zip` attachments in an isolated temporary directory and verifies them with `ArchiveGuard.safe_extract_zip` before admitting them into `EvercursionEnvelope`.
- Scans all outbound email bodies and generated attachments with `CredentialGuard.assert_no_cleartext_secrets`.
- Validates all autonomous newsletter subscription URLs via `NetworkGuard.validate_url_target` (HTTPS TLS 1.3 + Anti-SSRF).

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_email_channel_adapter.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_email_adapter_blocks_zip_slip_attachment` | [Vector B.2: Malicious ZIP Email Attachment] Quarantine and block Zip-Slip archive attachments. | **PASS** |
| `test_sec_email_adapter_blocks_spoofed_owner_and_taints_newsletter` | [Vector F.1 & F.2: Spoofed Sender & Newsletter Taint] Block spoofed owner and taint external newsletters. | **PASS** |
| `test_sec_email_adapter_blocks_outbound_secret_leak_and_ssrf_newsletter` | [Vector D.2 & C.2: Outbound DLP & Newsletter SSRF] Block cleartext secrets in replies and SSRF subscriptions. | **PASS** |
| `test_sec_email_adapter_rejects_tenant_suffix_in_address_and_routes_by_sender` | [Vector P.1 & T.1: Recipient Tenant-Suffix Injection & Sender Routing] Reject addresses embedding tenant suffixes and route users sharing Gotthard014@evercursion.ai strictly by authenticated From sender. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Live SMTP/Gmail delivery requires network credentials injected from Secret Manager at runtime.

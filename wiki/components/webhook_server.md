# Component Assessment: `webhook_server`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/app/webhook_server.py`](../../src/evercursion/app/webhook_server.py) or the security test suite in [`tests/security/test_sec_webhook_server.py`](../../tests/security/test_sec_webhook_server.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `webhook_server` |
| **Title** | Cloud Run & Gmail Pub/Sub Ingress Webhook Handler |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 2: Cloud Run & Zero-Interface Ingress |
| **Upstream Provenance** | `Evercursion Core` |
| **Mitigated Threat Vectors** | `B.1`, `F.1`, `P.1`, `A.3` |
| **Source File** | [`src/evercursion/app/webhook_server.py`](../../src/evercursion/app/webhook_server.py) (`sha256:cdc09da5b746`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_webhook_server.py`](../../tests/security/test_sec_webhook_server.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Mediates HTTP and Google Cloud Pub/Sub push requests on Cloud Run / Cloud Functions. Enforces strict payload size quotas, optional shared bearer token verification, strict base64 decoding, and fail-closed error translation without leaking stack traces.

---

## 3. Enforced Deterministic Invariants

- Rejects HTTP request bodies exceeding `max_payload_bytes` (HTTP 413) before parsing JSON or MIME.
- Verifies `expected_pubsub_token` using constant-time comparison when configured.
- Catches `EvercursionSecurityError` and returns structured 403/400 error responses without leaking internal paths or secrets.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_webhook_server.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_webhook_oversized_payload_and_invalid_token_rejected` | [Vector B.1 & F.1: DoS Payload Quota & Webhook Auth] Reject oversized payloads and forged tokens. | **PASS** |
| `test_sec_webhook_malformed_json_and_spoofed_email_fail_closed` | [Vector P.1 & F.1: Malformed Pub/Sub & Spoofed MIME] Return 400/403 without leaking stack traces. | **PASS** |
| `test_sec_webhook_valid_authenticated_pubsub_succeeds` | [Vector A.3: End-to-End Authenticated Pub/Sub Mediation] Process valid signed email and verify healthz. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- In production on Cloud Run, IAM OIDC push authentication is enforced at the Cloud Run ingress layer in addition to application-level verification.

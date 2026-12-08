# Component Assessment: `network_guard`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/guards/network_guard.py`](../../src/evercursion/security/guards/network_guard.py) or the security test suite in [`tests/security/test_sec_network_guard.py`](../../tests/security/test_sec_network_guard.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `network_guard` |
| **Title** | Ring-0 TLS 1.3 Transport & Socket-Pinned Anti-SSRF Network Guard |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `ActiveSecHarness` |
| **Mitigated Threat Vectors** | `C.1`, `C.2`, `C.3` |
| **Source File** | [`src/evercursion/security/guards/network_guard.py`](../../src/evercursion/security/guards/network_guard.py) (`sha256:ed63e311c600`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_network_guard.py`](../../tests/security/test_sec_network_guard.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Enforces HTTPS with TLS 1.3, full certificate chain & hostname verification, domain allowlisting, and socket-level IP validation against SSRF, cloud metadata theft (169.254.169.254), localhost pivoting, and DNS rebinding for all outbound newsletter subscriptions and external API calls.

---

## 3. Enforced Deterministic Invariants

- Rejects cleartext http://, ftp://, ws://, file://, and gopher:// schemes.
- Constructs ssl.SSLContext with minimum_version = ssl.TLSVersion.TLSv1_3, verify_mode = ssl.CERT_REQUIRED, and check_hostname = True.
- Resolves DNS once and validates every returned IP against loopback, link-local (169.254.0.0/16), RFC1918 private, multicast, and unspecified ranges.
- Rejects embedded URL credentials (user:pass@host).

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_network_guard.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_network_ssrf_cloud_metadata_and_loopback_blocked` | [Vector C.2: SSRF & Cloud Metadata Theft] Block 169.254.169.254, 127.0.0.1, and RFC1918 targets. | **PASS** |
| `test_sec_network_cleartext_http_and_embedded_credentials_blocked` | [Vector C.1 & C.3: Insecure Transport & URL Credentials] Reject http:// schemes and user:pass@ URLs. | **PASS** |
| `test_sec_network_tls13_hardened_context_and_ip_pinning` | [Vector C.1 & C.2: TLS 1.3 Enforcement & DNS Rebinding Pinning] Verify TLS 1.3 and pinned IP. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Application-layer data exfiltration to an explicitly allowlisted public domain (mitigated by pairing with CredentialGuard DLP inspection).

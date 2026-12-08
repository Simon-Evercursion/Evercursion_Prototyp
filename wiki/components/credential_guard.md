# Component Assessment: `credential_guard`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/guards/credential_guard.py`](../../src/evercursion/security/guards/credential_guard.py) or the security test suite in [`tests/security/test_sec_credential_guard.py`](../../tests/security/test_sec_credential_guard.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `credential_guard` |
| **Title** | Ring-0 Password Entropy, Dictionary Defense & Bidirectional Secret DLP Guard |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `ActiveSecHarness` |
| **Mitigated Threat Vectors** | `D.1`, `D.2`, `D.3` |
| **Source File** | [`src/evercursion/security/guards/credential_guard.py`](../../src/evercursion/security/guards/credential_guard.py) (`sha256:a8ed4c1dbd0e`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_credential_guard.py`](../../tests/security/test_sec_credential_guard.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Enforces high-entropy password validation, reverse cracker de-mangling (Leet-speak, affix stripping, CamelCase splitting) against dictionary and project-context wordlists, CSPRNG secret generation, and bidirectional cleartext secret redaction across emails, files, and Telos-Line graph nodes.

---

## 3. Enforced Deterministic Invariants

- Rejects any password shorter than min_length (14), below min_shannon_bits (56.0), or with fewer than 3 character classes.
- Reverses Leet-speak substitutions (0->o, 1->i/l, 3->e, 4->a, @->a, $->s) and strips digit/symbol affixes before matching against compromised dictionaries and project context words.
- Rejects keyboard walks (qwerty/qwertz/123456) and repeated character sequences.
- Redacts PEM private keys, API tokens (OpenAI, GitHub, AWS, Slack), and secret assignments into deterministic <REDACTED:TYPE:HASH8> placeholders.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_credential_guard.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_credential_leet_speak_and_context_dictionary_blocked` | [Vector D.1: Leet-Speak & Context Word Dictionary Attack] Reject mangled dictionary/project passwords. | **PASS** |
| `test_sec_credential_strong_csprng_secret_passes` | [Vector D.3: High-Entropy CSPRNG Secret Generation] Verify OS CSPRNG secrets satisfy all invariants. | **PASS** |
| `test_sec_credential_bidirectional_secret_dlp_enforced` | [Vector D.2: Cleartext Secret Exfiltration] Redact secrets on read and block cleartext secrets on write. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- Custom domain secrets not matching standard token prefixes or key=value patterns should be registered via project configuration.

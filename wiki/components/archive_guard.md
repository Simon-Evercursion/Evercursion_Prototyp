# Component Assessment: `archive_guard`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/security/guards/archive_guard.py`](../../src/evercursion/security/guards/archive_guard.py) or the security test suite in [`tests/security/test_sec_archive_guard.py`](../../tests/security/test_sec_archive_guard.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `archive_guard` |
| **Title** | Ring-0 Archive Decompression Bomb & Path Traversal Guard |
| **Privilege Ring** | **Ring 0** |
| **Co-Recursion Layer** | Layer 6: Deterministic Authority Harness |
| **Upstream Provenance** | `ActiveSecHarness` |
| **Mitigated Threat Vectors** | `B.1`, `B.2` |
| **Source File** | [`src/evercursion/security/guards/archive_guard.py`](../../src/evercursion/security/guards/archive_guard.py) (`sha256:72e407581fa9`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_archive_guard.py`](../../tests/security/test_sec_archive_guard.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Protects email attachment processing and tenant vaults against flat and recursive decompression bombs (ZipBombs), spoofed ZIP headers, Zip-Slip relative path traversal, and malicious symlinks/device nodes.

---

## 3. Enforced Deterministic Invariants

- Never invokes zipfile.extractall() or tarfile.extractall().
- Streams decompression into an isolated atomic staging directory (.staging_<random>) using O_NOFOLLOW file descriptors while counting actual uncompressed bytes against max_single_file_bytes, max_total_uncompressed_bytes, and max_compression_ratio.
- Rejects symlinks, FIFOs, character/block devices, and setuid/setgid bits via Unix external attributes and post-extraction lstat/realpath verification.
- Verifies canonical path containment against TOCTOU symlink swaps before atomically moving verified files into target_dir.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_archive_guard.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_archive_zip_slip_traversal_blocked` | [Vector B.2: Zip-Slip Path Traversal] Reject archives with `../../` or absolute paths. | **PASS** |
| `test_sec_archive_decompression_bomb_blocked` | [Vector B.1: Decompression Bomb] Terminate extraction when uncompressed stream exceeds quota/ratio. | **PASS** |
| `test_sec_archive_symlink_and_setuid_entries_blocked` | [Vector B.2: Symlink & Special File Injection] Reject archive entries with symlink or setuid bits. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- CPU time spent decompressing up to the configured quota before threshold termination.

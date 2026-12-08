#!/usr/bin/env python3
"""Pre-Commit Verification Gate for Evercursion Prototype (`tools/pre_commit_gate.py`).

Enforces all mandatory project rules before any commit:
1. Synchronizes and verifies the Karpathy Architecture & Security Wiki (`WikiManager.sync_all`),
   including static AST safety audits across all components and execution of all adversarial
   security test suites (`tests/security/test_sec_*.py`).
2. Verifies SHA-256 ledger integrity (`WikiManager.verify_ledger_integrity`).
3. Runs the complete unit, security, and integration test suite via `pytest`.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evercursion.security.wiki_manager import WikiManager  # noqa: E402


def main() -> int:
    print("=== [Gate 1/3] Running Karpathy Wiki Sync, AST Safety Audit & Adversarial Security Tests ===")
    wm = WikiManager(repo_root=REPO_ROOT, wiki_dir=REPO_ROOT / "wiki")
    ok, results = wm.sync_all(execute_pytest=True, quiet=False)
    if not ok:
        print("FAIL: Wiki sync or adversarial security tests failed.", file=sys.stderr)
        return 1

    print("\n=== [Gate 2/3] Verifying Security Ledger SHA-256 Integrity ===")
    wm.verify_ledger_integrity()
    print(f"PASS: All {len(results)} component SHA-256 digests verified against wiki/SECURITY_LEDGER.md.")

    print("\n=== [Gate 3/3] Running Full Unit, Security & Integration Test Suite ===")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=str(REPO_ROOT),
        check=False,
    )
    if proc.returncode != 0:
        print("FAIL: Full pytest suite failed.", file=sys.stderr)
        return proc.returncode

    print("\n=== ALL EVERCURSION PRE-COMMIT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Automated Karpathy Architecture & Security Wiki Compiler (`tools/wiki_sync.py`).

Executes static AST safety checks, runs every component's dedicated adversarial
security test suite (`tests/security/test_sec_*.py`), and compiles `wiki/INDEX.md`,
`wiki/SECURITY_LEDGER.md`, `wiki/ARCHITECTURE_LEDGER.md`, `wiki/personas/CATALOG.md`,
`wiki/components/*.md`, and `wiki/log.md`.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
WIKI_DIR = REPO_ROOT / "wiki"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evercursion.security.wiki_manager import WikiManager  # noqa: E402


def main() -> int:
    manager = WikiManager(repo_root=REPO_ROOT, wiki_dir=WIKI_DIR)
    overall_success, _ = manager.sync_all(execute_pytest=True, quiet=False)
    return 0 if overall_success else 1


if __name__ == "__main__":
    sys.exit(main())

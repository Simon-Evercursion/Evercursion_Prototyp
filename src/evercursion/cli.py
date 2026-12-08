"""CLI Entrypoints for Evercursion Prototype (`src/evercursion/cli.py`)."""

from __future__ import annotations

import sys
from pathlib import Path

from evercursion.security.wiki_manager import WikiManager


def main_wiki_sync() -> int:
    """Synchronize the Karpathy Architecture & Security Wiki."""
    repo_root = Path(__file__).resolve().parents[2]
    wm = WikiManager(repo_root=repo_root, wiki_dir=repo_root / "wiki")
    ok, _ = wm.sync_all(execute_pytest=True, quiet=False)
    return 0 if ok else 1


def main_gate() -> int:
    """Run the pre-commit verification gate."""
    repo_root = Path(__file__).resolve().parents[2]
    wm = WikiManager(repo_root=repo_root, wiki_dir=repo_root / "wiki")
    ok, _ = wm.sync_all(execute_pytest=True, quiet=False)
    if not ok:
        return 1
    wm.verify_ledger_integrity()
    return 0


if __name__ == "__main__":
    sys.exit(main_gate())

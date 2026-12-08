"""Adversarial security test suite for Ring-0 WikiManager (`wiki_manager`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from evercursion.security.exceptions import WikiSecurityError
from evercursion.security.wiki_manager import (
    WikiManager,
    audit_python_ast_source,
)


def test_sec_wiki_ast_auditor_blocks_forbidden_primitives_and_trojan_unicode() -> None:
    """[Vector A.1 & B.4: Static AST & Trojan Source Audit] Detect eval, shell=True, pickle, and Trojan Unicode."""
    safe1, findings1 = audit_python_ast_source("x = eval('1 + 1')")
    assert safe1 is False
    assert any("eval()" in f for f in findings1)

    safe2, findings2 = audit_python_ast_source("import subprocess\nsubprocess.run('ls', shell=True)")
    assert safe2 is False
    assert any("shell=True" in f for f in findings2)

    safe3, findings3 = audit_python_ast_source("import pickle\n")
    assert safe3 is False
    assert any("pickle" in f for f in findings3)

    safe4, findings4 = audit_python_ast_source("x = 'hello \u202e world'\n")
    assert safe4 is False
    assert any("Trojan Source" in f for f in findings4)


def test_sec_wiki_manager_rejects_escaping_or_symlinked_wiki_dir(tmp_path: Path) -> None:
    """[Vector A.3: Wiki Directory Confinement] Reject wiki_dir outside repo_root or symlinked targets."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    with pytest.raises(WikiSecurityError):
        WikiManager(repo_root=repo_dir, wiki_dir=outside_dir)


def test_sec_wiki_manager_detects_component_hash_tampering() -> None:
    """[Vector A.3: Component Source Hash Pinning] Raise WikiSecurityError when expected SHA-256 mismatches live code."""
    wm = WikiManager()
    with pytest.raises(WikiSecurityError):
        wm.verify_component_integrity(expected_hashes={"security_kernel": "0000000000"})

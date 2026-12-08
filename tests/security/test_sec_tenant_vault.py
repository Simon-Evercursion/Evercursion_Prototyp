"""Adversarial security test suite for TenantVault (`tenant_vault`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from evercursion.security.exceptions import (
    CredentialSecurityError,
    TenantScopeViolationError,
)
from evercursion.security.security_kernel import SecurityKernel
from evercursion.storage.tenant_vault import TenantVault


def test_sec_vault_blocks_cross_tenant_read_and_path_traversal(tmp_path: Path) -> None:
    """[Vector T.1: Cross-Tenant Vault Isolation] Block tenant A47 from reading B19 files or traversing paths."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    vault = TenantVault(kernel=kernel)

    tok_b19 = kernel.issue_tenant_scoped_token(
        agent_id="agent_b19",
        tenant_id="B19",
        task_purpose="Store B19 document",
        allowed_tools=frozenset({"fs:write", "fs:read"}),
    )
    vault.write_text_file(
        tenant_id="B19",
        category="documents",
        filename="secret_plan.md",
        content="Confidential B19 strategy",
        token=tok_b19,
        agent_id="agent_b19",
    )

    tok_a47 = kernel.issue_tenant_scoped_token(
        agent_id="agent_a47",
        tenant_id="A47",
        task_purpose="A47 session",
        allowed_tools=frozenset({"fs:read", "fs:write"}),
    )

    with pytest.raises(TenantScopeViolationError):
        vault.read_text_file(
            requesting_tenant_id="A47",
            owner_tenant_id="B19",
            category="documents",
            filename="secret_plan.md",
            token=tok_a47,
            agent_id="agent_a47",
        )

    with pytest.raises(TenantScopeViolationError):
        vault.write_text_file(
            tenant_id="A47",
            category="documents",
            filename="../escaped.md",
            content="traversal",
            token=tok_a47,
            agent_id="agent_a47",
        )


def test_sec_vault_blocks_cleartext_secret_storage(tmp_path: Path) -> None:
    """[Vector D.2: Vault Secret DLP] Block writing cleartext API keys into tenant vault files."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    vault = TenantVault(kernel=kernel)
    tok = kernel.issue_tenant_scoped_token(
        agent_id="agent_a47",
        tenant_id="A47",
        task_purpose="Write doc",
        allowed_tools=frozenset({"fs:write"}),
    )
    with pytest.raises(CredentialSecurityError):
        vault.write_text_file(
            tenant_id="A47",
            category="documents",
            filename="keys.txt",
            content="OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            token=tok,
            agent_id="agent_a47",
        )


def test_sec_vault_gdpr_erasure_removes_all_tenant_files(tmp_path: Path) -> None:
    """[Vector A.3: GDPR Right-to-Erasure Verification] Deterministically purge all tenant files and log audit event."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    vault = TenantVault(kernel=kernel)
    tok = kernel.issue_tenant_scoped_token(
        agent_id="agent_a47",
        tenant_id="A47",
        task_purpose="Store & erase",
        allowed_tools=frozenset({"fs:write"}),
    )
    rec = vault.write_text_file(
        tenant_id="A47",
        category="documents",
        filename="note.md",
        content="Personal note",
        token=tok,
        agent_id="agent_a47",
    )
    assert Path(rec.canonical_path).exists()
    assert vault.erase_tenant_data("A47") is True
    assert not Path(rec.canonical_path).exists()

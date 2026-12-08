"""Adversarial security test suite for Ring-0 TenantScopeGuard (`tenant_scope_guard`)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from evercursion.security.exceptions import TenantScopeViolationError
from evercursion.security.guards.tenant_scope_guard import (
    TelosFederationGrant,
    TenantScopeGuard,
)


def test_sec_tenant_path_traversal_and_injection_id_rejected(tmp_path: Path) -> None:
    """[Vector T.1: Cross-Tenant Path & Cypher Traversal] Reject malformed tenant IDs and cross-tenant paths."""
    guard = TenantScopeGuard(vault_root_dir=str(tmp_path / "vaults"))

    with pytest.raises(TenantScopeViolationError):
        guard.validate_tenant_id("../B19")
    with pytest.raises(TenantScopeViolationError):
        guard.validate_tenant_id("A47' OR 1=1 //")

    dir_a47 = guard.resolve_tenant_vault_dir("A47")
    dir_b19 = guard.resolve_tenant_vault_dir("B19")
    file_b19 = Path(dir_b19) / "private_notes.md"
    file_b19.write_text("B19 confidential thought", encoding="utf-8")

    # Tenant A47 must be blocked from reading B19's file
    with pytest.raises(TenantScopeViolationError):
        guard.verify_tenant_file_path(
            requesting_tenant_id="A47",
            target_file_path=str(file_b19),
        )

    # Tenant A47 can access its own file
    file_a47 = Path(dir_a47) / "own.md"
    file_a47.write_text("A47 thought", encoding="utf-8")
    assert guard.verify_tenant_file_path(
        requesting_tenant_id="A47",
        target_file_path=str(file_a47),
    ) == str(file_a47.resolve())


def test_sec_tenant_forged_or_unauthorized_federation_grant_blocked(tmp_path: Path) -> None:
    """[Vector T.2: Unauthorized Telos-Line Combination] Block cross-tenant Telos queries without valid grant."""
    guard = TenantScopeGuard(vault_root_dir=str(tmp_path / "vaults"))

    # Without a grant, A47 cannot request B19's Telos-Lines
    with pytest.raises(TenantScopeViolationError):
        guard.resolve_authorized_tenant_scopes(
            requesting_tenant_id="A47",
            requested_tenant_ids=("A47", "B19"),
        )

    # Issue a valid grant from B19 to A47
    grant = guard.issue_federation_grant(
        owner_tenant_id="B19",
        grantee_tenant_id="A47",
        ttl_seconds=3600.0,
    )
    scopes = guard.resolve_authorized_tenant_scopes(
        requesting_tenant_id="A47",
        requested_tenant_ids=("A47", "B19"),
    )
    assert scopes == frozenset({"A47", "B19"})

    # Forged signature on grant must fail closed
    forged_grant = TelosFederationGrant(
        grant_id=grant.grant_id,
        owner_tenant_id="C99",
        grantee_tenant_id="A47",
        allow_telos_read=True,
        allow_shared_ride_write=True,
        expires_at_unix=time.time() + 3600.0,
        signature=grant.signature,
    )
    with pytest.raises(TenantScopeViolationError):
        guard.verify_federation_grant(forged_grant)


def test_sec_tenant_federation_revocation_and_expiry_enforced(tmp_path: Path) -> None:
    """[Vector T.2: Grant Revocation & Expiry] Immediately block cross-user Telos access after revocation."""
    guard = TenantScopeGuard(vault_root_dir=str(tmp_path / "vaults"))
    grant = guard.issue_federation_grant(
        owner_tenant_id="B19",
        grantee_tenant_id="A47",
        ttl_seconds=60.0,
        current_time=1000.0,
    )
    # Expired at t=2000.0
    with pytest.raises(TenantScopeViolationError):
        guard.resolve_authorized_tenant_scopes(
            requesting_tenant_id="A47",
            requested_tenant_ids=("A47", "B19"),
            current_time=2000.0,
        )

    # Revoked at t=1010.0
    guard.revoke_federation_grant(grant.grant_id)
    with pytest.raises(TenantScopeViolationError):
        guard.resolve_authorized_tenant_scopes(
            requesting_tenant_id="A47",
            requested_tenant_ids=("A47", "B19"),
            current_time=1010.0,
        )

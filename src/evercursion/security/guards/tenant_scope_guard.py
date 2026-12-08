"""Ring-0 TenantScopeGuard: GDPR multi-tenant isolation and cryptographic Telos-Line federation.

Enforces the core Evercursion privacy rule:
1. By default, every user (`tenant_id`, e.g., `A47`) has strict, fail-closed access ONLY to
   their own filesystem vault directory and their own Neo4j `TelosLines` namespace.
2. Combining data and `TelosLines` across multiple users (`A47` + `B19`) requires an explicit,
   non-expired, HMAC-SHA256-authenticated `TelosFederationGrant` issued in Ring 0 after
   verified owner authorization.
3. Validates all tenant IDs against a strict alphanumeric grammar to prevent path traversal
   (`../`) and Cypher/SQL injection.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, Optional, Set, Tuple

from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import TenantScopeViolationError


_TENANT_ID_PATTERN: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,31}$")


@dataclass(frozen=True, slots=True)
class TelosFederationGrant:
    """Cryptographically signed Ring-0 authorization allowing multiple tenants to combine Telos-Lines.

    Attributes:
        grant_id: Unique hexadecimal identifier for this federation grant.
        owner_tenant_id: The tenant (`granter`) authorizing access to their Telos-Lines / data.
        grantee_tenant_id: The peer tenant (`grantee`) permitted to read/combine those Telos-Lines.
        allow_telos_read: Whether the grantee can retrieve memory nodes from `owner_tenant_id`.
        allow_shared_ride_write: Whether joint reflection rides can be written to the shared scope.
        expires_at_unix: Strict expiration timestamp (UNIX epoch seconds).
        signature: Ring-0 HMAC-SHA256 signature over the canonical grant fields.
    """

    grant_id: str
    owner_tenant_id: str
    grantee_tenant_id: str
    allow_telos_read: bool
    allow_shared_ride_write: bool
    expires_at_unix: float
    signature: str

    def canonical_bytes(self) -> bytes:
        """Return deterministic JSON bytes for Ring-0 HMAC signing and verification."""
        payload = {
            "allow_shared_ride_write": self.allow_shared_ride_write,
            "allow_telos_read": self.allow_telos_read,
            "expires_at_unix": round(self.expires_at_unix, 6),
            "grant_id": self.grant_id,
            "grantee_tenant_id": self.grantee_tenant_id,
            "owner_tenant_id": self.owner_tenant_id,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class TenantScopeGuard(SecureComponent):
    """Ring-0 guard mediating tenant filesystem paths, Neo4j namespaces, and cross-user Telos sharing."""

    def __init__(
        self,
        *,
        vault_root_dir: str,
        federation_secret: Optional[bytes] = None,
    ) -> None:
        self._vault_root_dir: str = os.path.realpath(vault_root_dir)
        os.makedirs(self._vault_root_dir, mode=0o700, exist_ok=True)
        self._federation_secret: bytes = (
            federation_secret if federation_secret is not None else secrets.token_bytes(32)
        )
        if len(self._federation_secret) < 32:
            raise TenantScopeViolationError(
                "Federation signing secret must be at least 32 bytes.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        self._active_grants: Dict[str, TelosFederationGrant] = {}
        self._revoked_grant_ids: Set[str] = set()

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="tenant_scope_guard",
            title="Ring-0 Multi-Tenant GDPR Isolation & Telos-Line Federation Guard",
            ring_level=0,
            source_path="src/evercursion/security/guards/tenant_scope_guard.py",
            security_test_path="tests/security/test_sec_tenant_scope_guard.py",
            threat_vectors=("T.1", "T.2", "A.3", "F.3"),
            summary=(
                "Enforces strict GDPR tenant isolation across the filesystem vault and Neo4j "
                "Telos-Lines. By default, a user (`A47`) can only access their own vault directory "
                "and graph namespace. Combining Telos-Lines across multiple users requires a "
                "cryptographically verified, time-bounded `TelosFederationGrant`."
            ),
            enforced_invariants=(
                "Validates all tenant identifiers against strict alphanumeric regex `^[A-Za-z0-9][A-Za-z0-9_-]{1,31}$`, blocking `../`, null bytes, and Cypher injection payloads.",
                "Resolves every tenant file path via `os.path.realpath()` and enforces prefix containment within `<vault_root>/<tenant_id>/`.",
                "Rejects cross-tenant Telos-Line or file access unless a valid, unrevoked, non-expired Ring-0 HMAC-signed `TelosFederationGrant` links `owner_tenant_id` and `grantee_tenant_id`.",
                "Supports instant grant revocation for GDPR Right-to-Erasure and consent withdrawal.",
            ),
            residual_risks=(
                "Requires pairing with EmailProvenanceGuard so incoming requests cannot spoof `requesting_tenant_id`.",
            ),
            corecursion_layer="Layer 6: Deterministic Authority Harness",
            upstream_origin="Evercursion Core / ActiveSecHarness",
        )

    @property
    def vault_root_dir(self) -> str:
        return self._vault_root_dir

    @staticmethod
    def validate_tenant_id(tenant_id: str) -> str:
        """Validate a tenant ID against strict format rules, failing closed on traversal or injection."""
        cleaned = str(tenant_id).strip()
        if not _TENANT_ID_PATTERN.match(cleaned) or ".." in cleaned:
            raise TenantScopeViolationError(
                f"Invalid or unsafe tenant identifier '{tenant_id}'.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        return cleaned

    def resolve_tenant_vault_dir(self, tenant_id: str) -> str:
        """Return the canonical filesystem directory for `tenant_id`, creating it with `0o700` mode."""
        valid_id = self.validate_tenant_id(tenant_id)
        candidate = os.path.join(self._vault_root_dir, valid_id)
        if os.path.islink(candidate):
            raise TenantScopeViolationError(
                f"Tenant vault directory '{candidate}' is a symbolic link.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        real_dir = os.path.realpath(candidate)
        if not real_dir.startswith(self._vault_root_dir + os.sep):
            raise TenantScopeViolationError(
                f"Tenant vault directory '{real_dir}' escaped vault root '{self._vault_root_dir}'.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        os.makedirs(real_dir, mode=0o700, exist_ok=True)
        return real_dir

    def verify_tenant_file_path(
        self,
        *,
        requesting_tenant_id: str,
        target_file_path: str,
        owner_tenant_id: Optional[str] = None,
        current_time: Optional[float] = None,
    ) -> str:
        """Verify that `requesting_tenant_id` is authorized to access `target_file_path`."""
        req_id = self.validate_tenant_id(requesting_tenant_id)
        effective_owner = self.validate_tenant_id(owner_tenant_id or req_id)

        if effective_owner != req_id:
            # Cross-tenant access requires an active federation grant
            authorized_scopes = self.resolve_authorized_tenant_scopes(
                requesting_tenant_id=req_id,
                requested_tenant_ids=(req_id, effective_owner),
                require_write=False,
                current_time=current_time,
            )
            if effective_owner not in authorized_scopes:
                raise TenantScopeViolationError(
                    f"Cross-tenant file access denied: tenant '{req_id}' lacks a federation grant for '{effective_owner}'.",
                    vector_id="T.1",
                    component_id="tenant_scope_guard",
                )

        owner_dir = self.resolve_tenant_vault_dir(effective_owner)
        if "\x00" in target_file_path:
            raise TenantScopeViolationError(
                "Null byte detected in target file path.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        if os.path.islink(target_file_path):
            raise TenantScopeViolationError(
                f"Symbolic link target '{target_file_path}' rejected in tenant vault.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        real_target = os.path.realpath(target_file_path)
        if not (real_target == owner_dir or real_target.startswith(owner_dir + os.sep)):
            raise TenantScopeViolationError(
                f"Path '{target_file_path}' escapes tenant '{effective_owner}' vault boundary '{owner_dir}'.",
                vector_id="T.1",
                component_id="tenant_scope_guard",
            )
        return real_target

    def issue_federation_grant(
        self,
        *,
        owner_tenant_id: str,
        grantee_tenant_id: str,
        ttl_seconds: float = 86_400.0 * 30,
        allow_telos_read: bool = True,
        allow_shared_ride_write: bool = False,
        current_time: Optional[float] = None,
    ) -> TelosFederationGrant:
        """Issue a Ring-0 cryptographically signed grant allowing `grantee_tenant_id` to combine Telos-Lines with `owner_tenant_id`."""
        owner = self.validate_tenant_id(owner_tenant_id)
        grantee = self.validate_tenant_id(grantee_tenant_id)
        if owner == grantee:
            raise TenantScopeViolationError(
                "Federation grant requires two distinct tenant IDs.",
                vector_id="T.2",
                component_id="tenant_scope_guard",
            )
        if ttl_seconds <= 0:
            raise TenantScopeViolationError(
                "Federation grant TTL must be positive.",
                vector_id="T.2",
                component_id="tenant_scope_guard",
            )

        now = current_time if current_time is not None else time.time()
        grant_id = secrets.token_hex(12)
        provisional = TelosFederationGrant(
            grant_id=grant_id,
            owner_tenant_id=owner,
            grantee_tenant_id=grantee,
            allow_telos_read=allow_telos_read,
            allow_shared_ride_write=allow_shared_ride_write,
            expires_at_unix=round(now + ttl_seconds, 6),
            signature="",
        )
        sig = hmac.new(
            self._federation_secret,
            provisional.canonical_bytes(),
            hashlib.sha256,
        ).hexdigest()
        signed_grant = TelosFederationGrant(
            grant_id=provisional.grant_id,
            owner_tenant_id=provisional.owner_tenant_id,
            grantee_tenant_id=provisional.grantee_tenant_id,
            allow_telos_read=provisional.allow_telos_read,
            allow_shared_ride_write=provisional.allow_shared_ride_write,
            expires_at_unix=provisional.expires_at_unix,
            signature=sig,
        )
        self._active_grants[grant_id] = signed_grant
        return signed_grant

    def revoke_federation_grant(self, grant_id: str) -> None:
        """Immediately revoke a previously issued `TelosFederationGrant`."""
        self._revoked_grant_ids.add(grant_id)
        self._active_grants.pop(grant_id, None)

    def verify_federation_grant(
        self,
        grant: TelosFederationGrant,
        *,
        current_time: Optional[float] = None,
    ) -> bool:
        """Verify HMAC authenticity, revocation status, and expiration of a `TelosFederationGrant`."""
        if grant.grant_id in self._revoked_grant_ids:
            raise TenantScopeViolationError(
                f"Federation grant '{grant.grant_id}' has been revoked.",
                vector_id="T.2",
                component_id="tenant_scope_guard",
            )
        expected_sig = hmac.new(
            self._federation_secret,
            grant.canonical_bytes(),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, grant.signature):
            raise TenantScopeViolationError(
                f"Forged or tampered TelosFederationGrant signature on '{grant.grant_id}'.",
                vector_id="T.2",
                component_id="tenant_scope_guard",
            )
        now = current_time if current_time is not None else time.time()
        if now > grant.expires_at_unix:
            raise TenantScopeViolationError(
                f"Federation grant '{grant.grant_id}' has expired.",
                vector_id="T.2",
                component_id="tenant_scope_guard",
            )
        return True

    def resolve_authorized_tenant_scopes(
        self,
        *,
        requesting_tenant_id: str,
        requested_tenant_ids: Optional[Iterable[str]] = None,
        explicit_grants: Tuple[TelosFederationGrant, ...] = (),
        require_write: bool = False,
        current_time: Optional[float] = None,
    ) -> FrozenSet[str]:
        """Resolve and verify the exact set of tenant namespaces `requesting_tenant_id` may query or write."""
        req_id = self.validate_tenant_id(requesting_tenant_id)
        targets = (
            {self.validate_tenant_id(t) for t in requested_tenant_ids}
            if requested_tenant_ids is not None
            else {req_id}
        )
        targets.add(req_id)

        if targets == {req_id}:
            return frozenset({req_id})

        all_candidate_grants = list(self._active_grants.values()) + list(explicit_grants)
        verified_owners: Set[str] = {req_id}

        for grant in all_candidate_grants:
            if grant.grantee_tenant_id != req_id:
                continue
            self.verify_federation_grant(grant, current_time=current_time)
            if require_write and not grant.allow_shared_ride_write:
                continue
            if not require_write and not grant.allow_telos_read:
                continue
            verified_owners.add(grant.owner_tenant_id)

        unauthorized = targets - verified_owners
        if unauthorized:
            raise TenantScopeViolationError(
                f"Tenant '{req_id}' is not authorized to combine Telos-Lines with {sorted(unauthorized)}.",
                vector_id="T.2",
                component_id="tenant_scope_guard",
            )
        return frozenset(targets)

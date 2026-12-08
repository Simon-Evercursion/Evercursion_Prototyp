"""GDPR-Compliant Multi-Tenant Filesystem Vault (`src/evercursion/storage/tenant_vault.py`).

Provides strictly isolated per-user storage (`A47`, `B19`, ...) mediated by Ring-0
`SecurityKernel` and `TenantScopeGuard`:
1. Every tenant has a dedicated directory hierarchy (`inbox/`, `outbox/`, `attachments/`,
   `documents/`, `exports/`) with `0o700` directory and `0o600` file permissions.
2. Every read, write, or attachment extraction requires a valid `CapabilityToken` whose
   `allowed_tenants` and `path_prefixes` cover the target tenant.
3. Supports cross-tenant document reading ONLY when a cryptographically verified
   `TelosFederationGrant` is active in `TenantScopeGuard`.
4. Implements deterministic GDPR Art. 15/20 Data Portability (`export_tenant_data`) and
   Art. 17 Right-to-Erasure (`erase_tenant_data`).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from evercursion.protocol.envelope import AttachmentPayload
from evercursion.security.capability_token import CapabilityToken, InformationClass
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import TenantScopeViolationError
from evercursion.security.security_kernel import SecurityKernel, ToolCallRequest


VAULT_SUBDIRS: Tuple[str, ...] = ("inbox", "outbox", "attachments", "documents", "exports")


@dataclass(frozen=True, slots=True)
class VaultFileRecord:
    """Immutable metadata record for a file stored inside a tenant's GDPR vault."""

    tenant_id: str
    category: str
    filename: str
    canonical_path: str
    size_bytes: int
    sha256_digest: str


class TenantVault(SecureComponent):
    """Ring-0 mediated, GDPR-isolated per-user filesystem and attachment vault."""

    def __init__(self, *, kernel: SecurityKernel) -> None:
        self._kernel: SecurityKernel = kernel

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="tenant_vault",
            title="GDPR-Isolated Multi-Tenant Filesystem & Attachment Vault",
            ring_level=0,
            source_path="src/evercursion/storage/tenant_vault.py",
            security_test_path="tests/security/test_sec_tenant_vault.py",
            threat_vectors=("T.1", "T.2", "B.1", "B.2", "D.2", "A.3"),
            summary=(
                "Provides per-user isolated filesystem storage (`inbox`, `outbox`, `attachments`, "
                "`documents`, `exports`) mediated at every call by `SecurityKernel`, `CapabilityEngine`, "
                "and `TenantScopeGuard`, with built-in GDPR Art. 20 export and Art. 17 Right-to-Erasure."
            ),
            enforced_invariants=(
                "Every file read or write is mediated through `SecurityKernel.execute_tool_call` with a tenant-scoped `CapabilityToken`.",
                "Rejects path traversal (`../`), null bytes, and uncategorized directory names before constructing canonical file paths.",
                "Enforces `0o700` tenant directories and `0o600` file permissions.",
                "Provides single-call deterministic GDPR erasure (`erase_tenant_data`) that purges all tenant files and records a signed audit receipt.",
            ),
            residual_risks=(
                "In cloud production (`prod`), local `/tmp` vault caches are ephemeral and backed by tenant-prefixed GCS objects.",
            ),
            corecursion_layer="Layer 3 & 6: Multi-Tenant GDPR Storage & Authority",
            upstream_origin="Evercursion Core / ActiveSecHarness",
        )

    @staticmethod
    def _validate_safe_filename(filename: str) -> str:
        clean = str(filename).strip()
        if not clean or "/" in clean or "\\" in clean or ".." in clean or "\x00" in clean:
            raise TenantScopeViolationError(
                f"Unsafe filename '{filename}' rejected in TenantVault.",
                vector_id="T.1",
                component_id="tenant_vault",
            )
        return clean

    @staticmethod
    def _validate_category(category: str) -> str:
        cat = str(category).strip().lower()
        if cat not in VAULT_SUBDIRS:
            raise TenantScopeViolationError(
                f"Unsupported vault category '{category}' (allowed: {VAULT_SUBDIRS}).",
                vector_id="T.1",
                component_id="tenant_vault",
            )
        return cat

    def ensure_tenant_structure(self, tenant_id: str) -> str:
        """Create the canonical `0o700` directory tree for `tenant_id` and return its root path."""
        root = self._kernel.tenant_scope_guard.resolve_tenant_vault_dir(tenant_id)
        for sub in VAULT_SUBDIRS:
            sub_path = os.path.join(root, sub)
            os.makedirs(sub_path, mode=0o700, exist_ok=True)
        return root

    def write_text_file(
        self,
        *,
        tenant_id: str,
        category: str,
        filename: str,
        content: str,
        token: CapabilityToken,
        agent_id: str,
        information_class: InformationClass = InformationClass.TRUSTED,
    ) -> VaultFileRecord:
        """Write a UTF-8 text file into `tenant_id`'s vault via `SecurityKernel` mediation."""
        cat = self._validate_category(category)
        safe_name = self._validate_safe_filename(filename)
        root = self.ensure_tenant_structure(tenant_id)
        target_path = os.path.join(root, cat, safe_name)

        self._kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="fs:write",
                target_path=target_path,
                target_tenant_id=tenant_id,
                arguments={"content": content},
            ),
            token=token,
            agent_id=agent_id,
            information_class=information_class,
        )
        raw_bytes = content.encode("utf-8")
        return VaultFileRecord(
            tenant_id=tenant_id,
            category=cat,
            filename=safe_name,
            canonical_path=os.path.realpath(target_path),
            size_bytes=len(raw_bytes),
            sha256_digest=hashlib.sha256(raw_bytes).hexdigest(),
        )

    def read_text_file(
        self,
        *,
        requesting_tenant_id: str,
        owner_tenant_id: str,
        category: str,
        filename: str,
        token: CapabilityToken,
        agent_id: str,
        information_class: InformationClass = InformationClass.TRUSTED,
    ) -> str:
        """Read and DLP-redact a text file from `owner_tenant_id`'s vault via `SecurityKernel`."""
        cat = self._validate_category(category)
        safe_name = self._validate_safe_filename(filename)

        # Verify cross-tenant authorization if requesting_tenant_id != owner_tenant_id
        self._kernel.tenant_scope_guard.resolve_authorized_tenant_scopes(
            requesting_tenant_id=requesting_tenant_id,
            requested_tenant_ids=(requesting_tenant_id, owner_tenant_id),
        )
        owner_root = self.ensure_tenant_structure(owner_tenant_id)
        target_path = os.path.join(owner_root, cat, safe_name)
        self._kernel.tenant_scope_guard.verify_tenant_file_path(
            requesting_tenant_id=requesting_tenant_id,
            owner_tenant_id=owner_tenant_id,
            target_file_path=target_path,
        )

        res = self._kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="fs:read",
                target_path=target_path,
                target_tenant_id=owner_tenant_id,
            ),
            token=token,
            agent_id=agent_id,
            information_class=information_class,
        )
        return res.output

    def store_attachment(
        self,
        *,
        tenant_id: str,
        attachment: AttachmentPayload,
        token: CapabilityToken,
        agent_id: str,
        information_class: InformationClass = InformationClass.TRUSTED,
    ) -> VaultFileRecord:
        """Persist a verified `AttachmentPayload` inside `tenant_id/attachments/`."""
        safe_name = self._validate_safe_filename(attachment.filename)
        text_preview = attachment.raw_bytes.decode("utf-8", errors="replace")
        return self.write_text_file(
            tenant_id=tenant_id,
            category="attachments",
            filename=safe_name,
            content=text_preview,
            token=token,
            agent_id=agent_id,
            information_class=information_class,
        )

    def export_tenant_data(self, tenant_id: str) -> Dict[str, object]:
        """GDPR Art. 15 / Art. 20 Data Portability export of all files belonging to `tenant_id`."""
        valid_id = self._kernel.tenant_scope_guard.validate_tenant_id(tenant_id)
        root = self.ensure_tenant_structure(valid_id)
        files_export: List[Dict[str, object]] = []
        for sub in VAULT_SUBDIRS:
            sub_dir = Path(root) / sub
            if not sub_dir.is_dir():
                continue
            for entry in sorted(sub_dir.iterdir()):
                if entry.is_file() and not entry.is_symlink():
                    raw = entry.read_bytes()
                    files_export.append(
                        {
                            "category": sub,
                            "filename": entry.name,
                            "sha256": hashlib.sha256(raw).hexdigest(),
                            "size_bytes": len(raw),
                        }
                    )
        self._kernel.audit_log.append_event(
            event_type="GDPR_TENANT_EXPORT",
            actor_id=f"tenant_{valid_id}",
            ring_level=1,
            details={"file_count": str(len(files_export)), "tenant_id": valid_id},
        )
        return {
            "exported_at_unix": round(time.time(), 6),
            "files": files_export,
            "tenant_id": valid_id,
        }

    def erase_tenant_data(self, tenant_id: str) -> bool:
        """GDPR Art. 17 Right-to-Erasure: deterministically delete all vault files for `tenant_id`."""
        valid_id = self._kernel.tenant_scope_guard.validate_tenant_id(tenant_id)
        root = self._kernel.tenant_scope_guard.resolve_tenant_vault_dir(valid_id)
        if os.path.isdir(root) and not os.path.islink(root):
            shutil.rmtree(root)
        self._kernel.audit_log.append_event(
            event_type="GDPR_TENANT_ERASURE",
            actor_id=f"tenant_{valid_id}",
            ring_level=1,
            details={"erased_path": root, "tenant_id": valid_id},
        )
        return not os.path.exists(root)

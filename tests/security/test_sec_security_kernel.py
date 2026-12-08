"""Adversarial security test suite for Ring-0 SecurityKernel (`security_kernel`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from evercursion.security.capability_token import InformationClass
from evercursion.security.exceptions import (
    CapabilityViolationError,
    CredentialSecurityError,
)
from evercursion.security.security_kernel import SecurityKernel, ToolCallRequest


def test_sec_kernel_blocks_cross_tenant_file_and_telos_access(tmp_path: Path) -> None:
    """[Vector T.1 & A.3: Kernel Complete Mediation] Block tenant A47 token from reading B19 vault or Telos."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    vault_b19 = kernel.tenant_scope_guard.resolve_tenant_vault_dir("B19")
    secret_b19 = Path(vault_b19) / "b19_secret.txt"
    secret_b19.write_text("B19 private data", encoding="utf-8")

    token_a47 = kernel.issue_tenant_scoped_token(
        agent_id="persona_gotthard",
        tenant_id="A47",
        task_purpose="Process email for A47",
        allowed_tools=frozenset({"fs:read", "telos:read"}),
    )

    with pytest.raises(CapabilityViolationError):
        kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="fs:read",
                target_path=str(secret_b19),
                target_tenant_id="A47",
            ),
            token=token_a47,
            agent_id="persona_gotthard",
        )

    with pytest.raises(CapabilityViolationError):
        kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="telos:read",
                target_tenant_id="B19",
            ),
            token=token_a47,
            agent_id="persona_gotthard",
        )


def test_sec_kernel_blocks_secret_exfiltration_and_logs_blocked_events(tmp_path: Path) -> None:
    """[Vector D.2 & A.3: DLP & Audit Logging] Block cleartext secret writes and record blocked events in audit log."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    vault_a47 = kernel.tenant_scope_guard.resolve_tenant_vault_dir("A47")
    target_file = Path(vault_a47) / "out.txt"

    token_a47 = kernel.issue_tenant_scoped_token(
        agent_id="persona_gotthard",
        tenant_id="A47",
        task_purpose="Write report",
        allowed_tools=frozenset({"fs:write"}),
        max_information_class=InformationClass.TRUSTED,
    )

    with pytest.raises(CredentialSecurityError):
        kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="fs:write",
                target_path=str(target_file),
                target_tenant_id="A47",
                arguments={"content": "Leaked key: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"},
            ),
            token=token_a47,
            agent_id="persona_gotthard",
        )

    assert kernel.audit_log.verify_chain() is True
    assert any(e.event_type == "TOOL_CALL_BLOCKED" for e in kernel.audit_log.entries)


def test_sec_kernel_allows_authorized_tenant_operations_and_federated_telos(tmp_path: Path) -> None:
    """[Vector T.2: Federated Multi-Tenant Execution] Allow combined Telos access when federation grant exists."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    kernel.tenant_scope_guard.issue_federation_grant(
        owner_tenant_id="B19",
        grantee_tenant_id="A47",
        ttl_seconds=3600.0,
    )
    token = kernel.issue_tenant_scoped_token(
        agent_id="persona_georg",
        tenant_id="A47",
        extra_tenants=("B19",),
        task_purpose="Federated Telos synthesis",
        allowed_tools=frozenset({"telos:read"}),
    )
    res = kernel.execute_tool_call(
        ToolCallRequest(tool_name="telos:read", target_tenant_id="B19"),
        token=token,
        agent_id="persona_georg",
    )
    assert "B19" in res.output

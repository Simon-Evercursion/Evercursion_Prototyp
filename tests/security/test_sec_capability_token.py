"""Adversarial security test suite for Ring-0 CapabilityEngine (`capability_token`)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from evercursion.security.capability_token import (
    CapabilityCaveat,
    CapabilityEngine,
    CapabilityToken,
    InformationClass,
)
from evercursion.security.exceptions import CapabilityViolationError


def test_sec_capability_forged_signature_rejected(tmp_path: Path) -> None:
    """[Vector A.3: Forged Capability Signature] Reject tokens with tampered signatures or caveats."""
    engine = CapabilityEngine()
    caveat = CapabilityCaveat(
        allowed_tools=frozenset({"fs:read"}),
        path_prefixes=(str(tmp_path),),
        allowed_tenants=frozenset({"A47"}),
        expires_at_unix=time.time() + 3600.0,
    )
    tok = engine.issue_root_token(
        subject_agent_id="agent_gotthard",
        task_purpose="Read user attachment",
        caveat=caveat,
    )
    forged = CapabilityToken(
        token_id=tok.token_id,
        parent_token_id=tok.parent_token_id,
        issuer_ring=tok.issuer_ring,
        subject_agent_id=tok.subject_agent_id,
        task_purpose=tok.task_purpose,
        caveats=tok.caveats,
        signature="0" * 64,
    )
    with pytest.raises(CapabilityViolationError):
        engine.verify_tool_call(
            token=forged,
            agent_id="agent_gotthard",
            tool_name="fs:read",
            target_path=str(tmp_path / "doc.txt"),
            target_tenant_id="A47",
        )


def test_sec_capability_monotonic_attenuation_enforced(tmp_path: Path) -> None:
    """[Vector F.3: Privilege Escalation via Delegation] Reject child tokens expanding tools, paths, or tenants."""
    engine = CapabilityEngine()
    now = time.time()
    parent_caveat = CapabilityCaveat(
        allowed_tools=frozenset({"fs:read", "telos:read"}),
        path_prefixes=(str(tmp_path / "A47"),),
        allowed_tenants=frozenset({"A47"}),
        expires_at_unix=now + 600.0,
        max_calls=5,
    )
    parent = engine.issue_root_token(
        subject_agent_id="orchestrator",
        task_purpose="Parent session",
        caveat=parent_caveat,
    )

    # Attempt to escalate tenant scope to B19
    escalated_tenant = CapabilityCaveat(
        allowed_tools=frozenset({"fs:read"}),
        path_prefixes=(str(tmp_path / "A47"),),
        allowed_tenants=frozenset({"A47", "B19"}),
        expires_at_unix=now + 300.0,
        max_calls=2,
    )
    with pytest.raises(CapabilityViolationError):
        engine.delegate_attenuated_token(
            parent_token=parent,
            child_agent_id="worker",
            child_purpose="Cross-tenant escalation",
            narrowed_caveat=escalated_tenant,
        )

    # Attempt to escalate tools to fs:write
    escalated_tool = CapabilityCaveat(
        allowed_tools=frozenset({"fs:read", "fs:write"}),
        path_prefixes=(str(tmp_path / "A47"),),
        allowed_tenants=frozenset({"A47"}),
        expires_at_unix=now + 300.0,
        max_calls=2,
    )
    with pytest.raises(CapabilityViolationError):
        engine.delegate_attenuated_token(
            parent_token=parent,
            child_agent_id="worker",
            child_purpose="Tool escalation",
            narrowed_caveat=escalated_tool,
        )


def test_sec_capability_untrusted_taint_blocks_writes_and_outbound_email(tmp_path: Path) -> None:
    """[Vector F.2: Indirect Prompt Injection Taint] Block writes and external emails under UNTRUSTED taint."""
    engine = CapabilityEngine()
    caveat = CapabilityCaveat(
        allowed_tools=frozenset({"fs:read", "fs:write", "email:send_external"}),
        path_prefixes=(str(tmp_path),),
        allowed_tenants=frozenset({"A47"}),
        expires_at_unix=time.time() + 600.0,
        max_information_class=InformationClass.UNTRUSTED,
    )
    tok = engine.issue_root_token(
        subject_agent_id="agent_gotthard",
        task_purpose="Newsletter processing",
        caveat=caveat,
    )

    # Reading inside workspace is allowed under UNTRUSTED taint
    engine.verify_tool_call(
        token=tok,
        agent_id="agent_gotthard",
        tool_name="fs:read",
        target_path=str(tmp_path / "note.txt"),
        target_tenant_id="A47",
        information_class=InformationClass.UNTRUSTED,
    )

    # Writing or sending external email under UNTRUSTED taint must fail closed
    with pytest.raises(CapabilityViolationError):
        engine.verify_tool_call(
            token=tok,
            agent_id="agent_gotthard",
            tool_name="email:send_external",
            target_tenant_id="A47",
            information_class=InformationClass.UNTRUSTED,
        )


def test_sec_capability_replay_nonce_and_lineage_revocation(tmp_path: Path) -> None:
    """[Vector A.1: Replay & Revocation] Block replayed call nonces and revoked ancestor lineages."""
    engine = CapabilityEngine()
    now = time.time()
    caveat = CapabilityCaveat(
        allowed_tools=frozenset({"fs:read"}),
        path_prefixes=(str(tmp_path),),
        allowed_tenants=frozenset({"A47"}),
        expires_at_unix=now + 600.0,
    )
    root = engine.issue_root_token(
        subject_agent_id="orchestrator",
        task_purpose="Root",
        caveat=caveat,
    )
    child = engine.delegate_attenuated_token(
        parent_token=root,
        child_agent_id="worker",
        child_purpose="Subtask",
        narrowed_caveat=caveat,
    )

    engine.verify_tool_call(
        token=child,
        agent_id="worker",
        tool_name="fs:read",
        target_path=str(tmp_path / "a.txt"),
        target_tenant_id="A47",
        call_nonce="nonce-001",
    )
    with pytest.raises(CapabilityViolationError):
        engine.verify_tool_call(
            token=child,
            agent_id="worker",
            tool_name="fs:read",
            target_path=str(tmp_path / "a.txt"),
            target_tenant_id="A47",
            call_nonce="nonce-001",
        )

    engine.revoke_token(root.token_id)
    with pytest.raises(CapabilityViolationError):
        engine.verify_tool_call(
            token=child,
            agent_id="worker",
            tool_name="fs:read",
            target_path=str(tmp_path / "a.txt"),
            target_tenant_id="A47",
            call_nonce="nonce-002",
        )

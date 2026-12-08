"""Adversarial security test suite for Ring-0 HashChainedAuditLog (`audit_log`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from evercursion.security.audit_log import AuditLogEntry, HashChainedAuditLog
from evercursion.security.exceptions import AuditIntegrityError


def test_sec_audit_log_hash_chain_tampering_detected() -> None:
    """[Vector A.3: Audit Log Tampering] Detect modification, reordering, or deletion of log entries."""
    log = HashChainedAuditLog()
    e0 = log.append_event(event_type="INIT", actor_id="kernel", ring_level=0)
    e1 = log.append_event(event_type="EMAIL_IN", actor_id="adapter", ring_level=2)
    assert log.verify_chain() is True

    tampered_e1 = AuditLogEntry(
        sequence_id=e1.sequence_id,
        timestamp_unix=e1.timestamp_unix,
        event_type="FORGED_EVENT",
        actor_id=e1.actor_id,
        ring_level=e1.ring_level,
        vector_id=e1.vector_id,
        details=e1.details,
        prev_entry_hash=e1.prev_entry_hash,
        entry_hash=e1.entry_hash,
        hmac_signature=e1.hmac_signature,
        encrypted_payload=e1.encrypted_payload,
    )
    with pytest.raises(AuditIntegrityError):
        log.verify_chain((e0, tampered_e1))


def test_sec_audit_log_dlp_secret_redaction_and_trojan_unicode_stripping() -> None:
    """[Vector D.2 & B.4: Secret Leakage & Log Injection] Scrub API keys, passwords, and Trojan Unicode."""
    log = HashChainedAuditLog()
    fake_openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    entry = log.append_event(
        event_type="TEST\u202e_EVENT\x1b[31m",
        actor_id="agent_a47",
        ring_level=2,
        details={
            "api_key": fake_openai,
            "cmd": f"curl -H 'Authorization: Bearer {fake_openai}'",
        },
    )
    details_dict = dict(entry.details)
    assert fake_openai not in details_dict["api_key"]
    assert "<REDACTED:" in details_dict["api_key"]
    assert "\u202e" not in entry.event_type
    assert "\x1b" not in entry.event_type


def test_sec_audit_log_tier2_sealed_payload_and_symlink_rejection(tmp_path: Path) -> None:
    """[Vector A.3: Split-Horizon Vault Protection] Reject symlinked vault files and verify 0o600 permissions."""
    log = HashChainedAuditLog()
    log.append_event(
        event_type="VAULT_WRITE",
        actor_id="tenant_A47",
        ring_level=2,
        details={"path": "/secret/internal/path.txt"},
    )
    exported = log.export_jsonl(include_cleartext_details=False)
    assert "/secret/internal/path.txt" not in exported

    vault_file = tmp_path / "audit.jsonl"
    written = log.write_vault_file(vault_file)
    assert (written.stat().st_mode & 0o777) == 0o600

    symlink_target = tmp_path / "evil_link.jsonl"
    symlink_target.symlink_to(vault_file)
    with pytest.raises(AuditIntegrityError):
        log.write_vault_file(symlink_target)

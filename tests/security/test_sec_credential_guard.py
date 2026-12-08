"""Adversarial security test suite for Ring-0 CredentialGuard (`credential_guard`)."""

from __future__ import annotations

import pytest

from evercursion.security.exceptions import CredentialSecurityError
from evercursion.security.guards.credential_guard import CredentialGuard


def test_sec_credential_leet_speak_and_context_dictionary_blocked() -> None:
    """[Vector D.1: Leet-Speak & Context Word Dictionary Attack] Reject mangled dictionary/project passwords."""
    guard = CredentialGuard()
    with pytest.raises(CredentialSecurityError):
        guard.validate_password_strength("3v3rcurs10n#2026!Xy")
    with pytest.raises(CredentialSecurityError):
        guard.validate_password_strength("P@ssw0rd!987654321")


def test_sec_credential_strong_csprng_secret_passes() -> None:
    """[Vector D.3: High-Entropy CSPRNG Secret Generation] Verify OS CSPRNG secrets satisfy all invariants."""
    guard = CredentialGuard()
    secret = guard.generate_strong_secret(32)
    guard.validate_password_strength(secret)


def test_sec_credential_bidirectional_secret_dlp_enforced() -> None:
    """[Vector D.2: Cleartext Secret Exfiltration] Redact secrets on read and block cleartext secrets on write."""
    guard = CredentialGuard()
    sample = "Config: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    redacted = guard.redact_secrets(sample)
    assert "sk-proj-" not in redacted
    assert "<REDACTED:OPENAI_KEY:" in redacted

    with pytest.raises(CredentialSecurityError):
        guard.assert_no_cleartext_secrets(sample)

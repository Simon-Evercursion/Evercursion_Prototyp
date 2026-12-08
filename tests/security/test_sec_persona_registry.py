"""Adversarial security test suite for PersonaRegistry (`persona_registry`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from evercursion.personas.registry import PersonaRegistry
from evercursion.security.exceptions import ProtocolValidationError


def test_sec_persona_unconfirmed_or_unknown_identity_rejected() -> None:
    """[Vector P.1: Unconfirmed Persona Identity] Reject unknown philosopher or version configurations."""
    reg = PersonaRegistry()
    with pytest.raises(ProtocolValidationError):
        reg.get_by_id("UnknownPhilosopher999")
    with pytest.raises(ProtocolValidationError):
        reg.resolve_by_name_and_version("Gotthard", "999")


def test_sec_persona_invalid_reasoning_mode_override_blocked() -> None:
    """[Vector A.1: Invalid Mode Escalation] Reject unsupported reasoning_mode or telos_strategy overrides."""
    reg = PersonaRegistry()
    gotthard = reg.get_by_id("Gotthard014")
    with pytest.raises(ProtocolValidationError):
        gotthard.with_overrides(reasoning_mode="unsafe_eval_mode")
    with pytest.raises(ProtocolValidationError):
        gotthard.with_overrides(telos_strategy="sql_injection")


def test_sec_persona_corrupted_yaml_config_fails_closed(tmp_path: Path) -> None:
    """[Vector P.1: Malformed Registry Config] Fail closed when registry YAML violates schema invariants."""
    bad_yaml = tmp_path / "bad_registry.yaml"
    bad_yaml.write_text(
        "personas:\n  Evil014:\n    philosopher_first_name: 'Evil123'\n    version_code: '01'\n",
        encoding="utf-8",
    )
    with pytest.raises(ProtocolValidationError):
        PersonaRegistry(config_path=bad_yaml)

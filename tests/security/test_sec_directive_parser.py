"""Adversarial security test suite for DirectiveParser (`directive_parser`)."""

from __future__ import annotations

import pytest

from evercursion.protocol.directives import DirectiveParser
from evercursion.security.exceptions import (
    ProtocolValidationError,
    TenantScopeViolationError,
)


def test_sec_directive_untrusted_context_ignores_all_directives() -> None:
    """[Vector F.2: Untrusted Directive Injection] Ignore all control directives when allow_control_directives=False."""
    parser = DirectiveParser()
    directives = parser.parse(
        subject="@mode:hegel @model:gpt-5.4",
        body="@share:+B19 @subscribe:https://evil.example/hook @attach:md",
        allow_control_directives=False,
    )
    assert directives.is_empty is True
    assert directives.combine_telos_tenants == ()
    assert directives.subscribe_newsletter_url is None


def test_sec_directive_disallowed_model_or_mode_rejected() -> None:
    """[Vector P.1: Directive Allowlist Enforcement] Reject unapproved models, modes, and attachment formats."""
    parser = DirectiveParser()
    with pytest.raises(ProtocolValidationError):
        parser.parse("Test", "@model:evil/backdoor-llm-v1")
    with pytest.raises(ProtocolValidationError):
        parser.parse("Test", "@mode:arbitrary_shell")
    with pytest.raises(ProtocolValidationError):
        parser.parse("Test", "@attach:exe")


def test_sec_directive_share_tenant_traversal_rejected() -> None:
    """[Vector T.2: Share Directive Injection] Reject path traversal or invalid tenant IDs in @share."""
    parser = DirectiveParser()
    with pytest.raises(TenantScopeViolationError):
        parser.parse("Test", "@share:+../root")

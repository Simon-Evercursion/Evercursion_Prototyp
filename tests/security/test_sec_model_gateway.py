"""Adversarial security test suite for ModelGateway (`model_gateway`)."""

from __future__ import annotations

import pytest

from evercursion.models.gateway import ModelGateway
from evercursion.security.exceptions import ModelSecurityError


def test_sec_model_gateway_rejects_unapproved_roles_and_models() -> None:
    """[Vector A.1 & P.1: Role & Model Allowlist] Reject unapproved model roles and model slugs."""
    gw = ModelGateway()
    with pytest.raises(ModelSecurityError):
        gw.generate(role="root_shell", model="gpt-5.4-nano", prompt="Hello")
    with pytest.raises(ModelSecurityError):
        gw.generate(role="answerer", model="unapproved/model-v1", prompt="Hello")


def test_sec_model_gateway_scrubs_secrets_in_prompts_and_outputs() -> None:
    """[Vector D.2: Bidirectional Prompt & Completion DLP] Scrub secrets before LLM call and on completion."""
    seen_prompts: list[str] = []

    def responder(role: str, model: str, prompt: str) -> str:
        seen_prompts.append(prompt)
        return "Echoing leaked key: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

    gw = ModelGateway(custom_responder=responder)
    res = gw.generate(
        role="answerer",
        model="gpt-5.4-nano",
        prompt="User text with key sk-proj-9999999999999999999999999999",
    )
    assert res.redacted_prompt is True
    assert "sk-proj-" not in seen_prompts[0]
    assert "sk-proj-" not in res.text
    assert "<REDACTED:OPENAI_KEY:" in res.text

"""Unit tests for GuentherReflexionEngine, HegelDanceEngine, PolyRouter, and CoRecursionOrchestrator."""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

from tests.security.test_sec_corecursion_orchestrator import _build_orchestrator


def test_orchestrator_guenther_to_hegel_switch_and_telos_memory(tmp_path: Path) -> None:
    orch = _build_orchestrator(tmp_path)

    # Turn 1: User emails Gotthard014@evercursion.ai
    m1 = EmailMessage()
    m1["From"] = "alice@evercursion.ai"
    m1["To"] = "Gotthard014@evercursion.ai"
    m1["Subject"] = "Polycontextural Theory of Mind"
    m1["Message-ID"] = "<turn1@evercursion.ai>"
    m1["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    m1.set_content("How do Objective, Subjective, and Conceptual standpoints interact?")

    r1 = orch.process_raw_email(m1.as_bytes())
    assert r1.active_persona.persona_id == "Gotthard014"
    assert r1.outbound_email is not None
    assert "Gotthard (v014)" in r1.friendly_reply_body
    assert "guenther_osb" in r1.telos_ride.station_path()

    # Turn 2: User switches to Hegel Dance (`@mode:hegel`), requests attachment (`@attach:md`),
    # and subscribes to an external newsletter (`@subscribe:https://evercursion.ai/newsletter`)
    m2 = EmailMessage()
    m2["From"] = "alice@evercursion.ai"
    m2["To"] = "Gotthard014@evercursion.ai"
    m2["Subject"] = "Re: Polycontextural Theory of Mind"
    m2["In-Reply-To"] = "<turn1@evercursion.ai>"
    m2["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    m2.set_content(
        "Now let us examine this paradox with @mode:hegel @model:qwen3.6-flash "
        "@attach:md @subscribe:https://evercursion.ai/newsletter"
    )

    r2 = orch.process_raw_email(m2.as_bytes())
    assert r2.active_persona.persona_id == "Georg014"
    assert r2.active_persona.default_engine_model == "qwen3.6-flash"
    assert r2.subscribed_newsletter_host == "evercursion.ai"
    assert len(r2.retrieved_memories) >= 1
    assert r2.outbound_email is not None
    assert r2.outbound_email.envelope.persona_address.address == "Georg014@evercursion.ai"
    assert len(r2.outbound_email.envelope.attachments) == 1
    assert r2.outbound_email.envelope.attachments[0].filename == "georg_reflection.md"

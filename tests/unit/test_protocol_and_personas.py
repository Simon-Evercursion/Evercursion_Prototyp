"""Unit tests for the Zero-Interface Protocol, PersonaAddress, Directives, and EmailChannelAdapter."""

from __future__ import annotations

from email.message import EmailMessage

import pytest

from evercursion.personas.registry import PersonaRegistry
from evercursion.protocol.address import PersonaAddress
from evercursion.protocol.channels.email_adapter import EmailChannelAdapter
from evercursion.protocol.directives import DirectiveParser
from evercursion.protocol.envelope import AttachmentPayload
from evercursion.security.exceptions import ProtocolValidationError
from evercursion.security.guards.email_provenance_guard import EmailProvenanceGuard


def test_persona_address_parsing_and_switching() -> None:
    addr = PersonaAddress.parse('"Gotthard (Evercursion)" <Gotthard014@evercursion.ai>')
    assert addr.philosopher_name == "Gotthard"
    assert addr.version_code == "014"
    assert addr.persona_id == "Gotthard014"
    assert addr.local_part == "Gotthard014"
    assert addr.address == "Gotthard014@evercursion.ai"

    hegel_addr = addr.with_philosopher("Georg")
    assert hegel_addr.address == "Georg014@evercursion.ai"

    with pytest.raises(ProtocolValidationError):
        PersonaAddress.parse("Gotthard014-A47@evercursion.ai")


def test_persona_registry_resolves_gotthard_and_georg() -> None:
    reg = PersonaRegistry()
    gotthard = reg.get_by_id("Gotthard014")
    assert gotthard.reasoning_mode == "guenther_osb"
    assert gotthard.format_address() == "Gotthard014@evercursion.ai"

    georg = reg.resolve_by_philosopher_or_mode("Hegel")
    assert georg.persona_id == "Georg014"
    assert georg.reasoning_mode == "hegel_dance"
    assert georg.format_address() == "Georg014@evercursion.ai"


def test_directive_parser_inline_and_natural_language() -> None:
    parser = DirectiveParser()
    d1 = parser.parse(
        "Philosophical inquiry @mode:hegel",
        "Please also @model:qwen3.6-flash and @share:+B19 @attach:md",
    )
    assert d1.reasoning_mode_override == "hegel_dance"
    assert d1.switch_persona_name == "Georg"
    assert d1.model_override == "qwen3.6-flash"
    assert d1.combine_telos_tenants == ("B19",)
    assert d1.request_attachment_format == "md"

    d2 = parser.parse(
        "Frage zur Dialektik",
        "Bitte wechsle zu Hegel und sende mir die Analyse als Anhang.",
    )
    assert d2.reasoning_mode_override == "hegel_dance"
    assert d2.switch_persona_name == "Georg"
    assert d2.request_attachment_format == "md"


def test_email_channel_adapter_roundtrip_with_attachment() -> None:
    prov = EmailProvenanceGuard(
        tenant_owner_emails={"A47": frozenset({"alice@evercursion.ai"})},
        require_strict_dmarc=True,
    )
    adapter = EmailChannelAdapter(provenance_guard=prov)

    msg = EmailMessage()
    msg["From"] = "Dr. Alice Example <alice@evercursion.ai>"
    msg["Delivered-To"] = "Gotthard014@evercursion.ai"
    msg["To"] = "Gotthard014@evercursion.ai"
    msg["Subject"] = "Co-Recursion & Telos-Lines"
    msg["Message-ID"] = "<msg-001@evercursion.ai>"
    msg["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content("Hello Gotthard, please switch to Hegel and send the synthesis as an attachment.")
    msg.add_attachment(
        b"# Notes on Polycontexturality\nThree standpoints O, S, B.",
        maintype="text",
        subtype="markdown",
        filename="notes.md",
    )

    inbound = adapter.parse_raw_mime_email(msg.as_bytes())
    assert inbound.verified_tenant_id == "A47"
    assert inbound.persona_address.persona_id == "Gotthard014"
    assert inbound.directives.switch_persona_name == "Georg"
    assert len(inbound.attachments) == 1
    assert inbound.attachments[0].filename == "notes.md"

    outbound_att = AttachmentPayload(
        filename="hegel_synthesis.md",
        content_type="text/markdown",
        raw_bytes=b"# Dialectical Synthesis\nBeing, Essence, Concept.",
    )
    pkg = adapter.compose_outbound_email(
        inbound=inbound,
        reply_body="Dear Alice,\n\nHere is our dialectical reflection.\n\nWarm regards,\nGeorg (v014)",
        active_persona_name="Georg",
        active_version_code="014",
        generated_attachments=(outbound_att,),
    )
    assert pkg.envelope.persona_address.address == "Georg014@evercursion.ai"
    assert pkg.envelope.verified_tenant_id == "A47"
    assert pkg.envelope.in_reply_to == "<msg-001@evercursion.ai>"
    assert pkg.envelope.subject == "Re: Co-Recursion & Telos-Lines"
    assert b"hegel_synthesis.md" in pkg.raw_mime_bytes

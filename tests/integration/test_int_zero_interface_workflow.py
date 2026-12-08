"""End-to-End Integration Test for the Evercursion Zero-Interface Workflow."""

from __future__ import annotations

import base64
import json
from email.message import EmailMessage
from pathlib import Path

from evercursion.app.webhook_server import WebhookRequestHandler
from evercursion.corecursion.orchestrator import CoRecursionOrchestrator
from evercursion.security.guards.email_provenance_guard import EmailProvenanceGuard
from evercursion.security.guards.network_guard import NetworkGuard
from evercursion.security.security_kernel import SecurityKernel


def test_int_complete_multi_user_corecursion_and_gdpr_lifecycle(tmp_path: Path) -> None:
    """Verify full lifecycle: User A47 (Gotthard) + User B19 (Georg) + Federation + Newsletter + GDPR Erasure."""
    prov = EmailProvenanceGuard(
        tenant_owner_emails={
            "A47": frozenset({"alice@evercursion.ai"}),
            "B19": frozenset({"bob@evercursion.ai"}),
        },
        require_strict_dmarc=True,
    )
    net = NetworkGuard(dns_resolver=lambda host, port: ["93.184.216.34"])
    kernel = SecurityKernel(
        workspace_dir=str(tmp_path),
        email_provenance_guard=prov,
        network_guard=net,
    )
    orch = CoRecursionOrchestrator(kernel=kernel)
    webhook = WebhookRequestHandler(
        orchestrator=orch,
        expected_pubsub_token="prod-pubsub-secret",
    )

    # 1. User A47 sends an email with a Markdown attachment to Gotthard014@evercursion.ai via Pub/Sub
    email_a47 = EmailMessage()
    email_a47["From"] = "Dr. Alice Example <alice@evercursion.ai>"
    email_a47["Delivered-To"] = "Gotthard014@evercursion.ai"
    email_a47["To"] = "gateway@evercursion.ai"
    email_a47["Subject"] = "Polycontextural Logic & Semantic Surplus"
    email_a47["Message-ID"] = "<a47-msg-1@evercursion.ai>"
    email_a47["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    email_a47.set_content(
        "Hello Gotthard, let us analyze how polycontexturality preserves semantic surplus."
    )
    email_a47.add_attachment(
        b"# Research Note\nThree contextures O, S, B prevent premature reduction.",
        maintype="text",
        subtype="markdown",
        filename="research_note.md",
    )

    pubsub_payload = json.dumps(
        {"message": {"data": base64.b64encode(email_a47.as_bytes()).decode("ascii")}}
    ).encode("utf-8")
    resp1 = webhook.handle_pubsub_push(pubsub_payload, query_token="prod-pubsub-secret")
    assert resp1.status_code == 200
    assert resp1.body["active_persona"] == "Gotthard014"

    # 2. User B19 sends an email directly to Georg014@evercursion.ai (Hegel Negation Dance)
    email_b19 = EmailMessage()
    email_b19["From"] = "Bob Example <bob@evercursion.ai>"
    email_b19["To"] = "Georg014@evercursion.ai"
    email_b19["Subject"] = "Dialectical Negation Dance on Paradoxes"
    email_b19["Message-ID"] = "<b19-msg-1@evercursion.ai>"
    email_b19["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    email_b19.set_content(
        "[force_wider] Analyze the paradox of self-extending teleology using Hegel Dance."
    )
    res_b19 = orch.process_raw_email(email_b19.as_bytes())
    assert res_b19.active_persona.persona_id == "Georg014"
    assert res_b19.inbound_envelope.verified_tenant_id == "B19"
    assert "dance_sibling" in res_b19.telos_ride.station_path()

    # 3. User B19 authorizes a Ring-0 TelosFederationGrant so User A47 can combine Telos-Lines
    grant = kernel.tenant_scope_guard.issue_federation_grant(
        owner_tenant_id="B19",
        grantee_tenant_id="A47",
        ttl_seconds=3600.0,
    )
    assert grant.owner_tenant_id == "B19"

    # 4. User A47 replies, switching to Georg (Hegel Dance), combining Telos-Lines with B19 (`@share:+B19`),
    #    and requesting a JSON synthesis attachment (`@attach:json`)
    email_a47_turn2 = EmailMessage()
    email_a47_turn2["From"] = "alice@evercursion.ai"
    email_a47_turn2["To"] = "Gotthard014@evercursion.ai"
    email_a47_turn2["Subject"] = "Re: Polycontextural Logic & Semantic Surplus"
    email_a47_turn2["In-Reply-To"] = "<a47-msg-1@evercursion.ai>"
    email_a47_turn2["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    email_a47_turn2.set_content(
        "Please switch to Hegel and combine our Telos-Lines: @mode:hegel @share:+B19 @attach:json"
    )
    res_combined = orch.process_raw_email(email_a47_turn2.as_bytes())
    assert res_combined.active_persona.persona_id == "Georg014"
    retrieved_owners = {m.owner_tenant_id for m in res_combined.retrieved_memories}
    assert "A47" in retrieved_owners and "B19" in retrieved_owners
    assert res_combined.outbound_email is not None
    assert res_combined.outbound_email.envelope.attachments[0].filename == "georg_reflection.json"

    # 5. Verify GDPR Export and Right-to-Erasure for Tenant B19
    export_b19 = orch.tenant_vault.export_tenant_data("B19")
    assert export_b19["tenant_id"] == "B19"
    assert len(list(export_b19["files"])) >= 2  # type: ignore[arg-type]

    assert orch.tenant_vault.erase_tenant_data("B19") is True
    assert orch.telos_store.erase_tenant_rides("B19") == 1

    # 6. Verify Ring-0 HashChainedAuditLog integrity across the entire workflow
    assert kernel.audit_log.verify_chain() is True

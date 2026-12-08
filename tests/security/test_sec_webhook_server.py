"""Adversarial security test suite for WebhookRequestHandler (`webhook_server`)."""

from __future__ import annotations

import base64
import json
from email.message import EmailMessage
from pathlib import Path

from evercursion.app.webhook_server import WebhookRequestHandler
from tests.security.test_sec_corecursion_orchestrator import _build_orchestrator


def test_sec_webhook_oversized_payload_and_invalid_token_rejected(tmp_path: Path) -> None:
    """[Vector B.1 & F.1: DoS Payload Quota & Webhook Auth] Reject oversized payloads and forged tokens."""
    orch = _build_orchestrator(tmp_path)
    handler = WebhookRequestHandler(
        orchestrator=orch,
        max_payload_bytes=512,
        expected_pubsub_token="secret-pubsub-token-123",
    )

    resp_413 = handler.handle_pubsub_push(b"x" * 1024, query_token="secret-pubsub-token-123")
    assert resp_413.status_code == 413

    resp_401 = handler.handle_pubsub_push(b"{}", query_token="wrong-token")
    assert resp_401.status_code == 401


def test_sec_webhook_malformed_json_and_spoofed_email_fail_closed(tmp_path: Path) -> None:
    """[Vector P.1 & F.1: Malformed Pub/Sub & Spoofed MIME] Return 400/403 without leaking stack traces."""
    orch = _build_orchestrator(tmp_path)
    handler = WebhookRequestHandler(orchestrator=orch)

    resp_400 = handler.handle_pubsub_push(b"not-json")
    assert resp_400.status_code == 400

    spoof = EmailMessage()
    spoof["From"] = "alice@evercursion.ai"
    spoof["To"] = "Gotthard014@evercursion.ai"
    spoof["Subject"] = "Spoofed"
    spoof["Authentication-Results"] = "mx.google.com; spf=fail; dkim=fail; dmarc=fail"
    spoof.set_content("Hello")

    pubsub_body = json.dumps(
        {"message": {"data": base64.b64encode(spoof.as_bytes()).decode("ascii")}}
    ).encode("utf-8")
    resp_403 = handler.handle_pubsub_push(pubsub_body)
    assert resp_403.status_code == 403
    assert resp_403.body["status"] == "blocked"


def test_sec_webhook_valid_authenticated_pubsub_succeeds(tmp_path: Path) -> None:
    """[Vector A.3: End-to-End Authenticated Pub/Sub Mediation] Process valid signed email and verify healthz."""
    orch = _build_orchestrator(tmp_path)
    handler = WebhookRequestHandler(
        orchestrator=orch,
        expected_pubsub_token="valid-token",
    )
    msg = EmailMessage()
    msg["From"] = "alice@evercursion.ai"
    msg["To"] = "Gotthard014@evercursion.ai"
    msg["Subject"] = "Valid Pub/Sub Test"
    msg["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content("Hello Gotthard!")

    body = json.dumps(
        {"message": {"data": base64.b64encode(msg.as_bytes()).decode("ascii")}}
    ).encode("utf-8")
    resp = handler.handle_pubsub_push(body, query_token="valid-token")
    assert resp.status_code == 200
    assert resp.body["status"] == "processed"

    health = handler.handle_healthz()
    assert health.status_code == 200
    assert health.body["audit_chain_verified"] is True

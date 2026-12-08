"""Cloud Run & Google Cloud Functions Webhook Server (`src/evercursion/app/webhook_server.py`).

Provides the production HTTP/PubSub ingress boundary for Evercursion on Google Cloud:
1. `/healthz`: Readiness and Ring-0 `HashChainedAuditLog` integrity probe.
2. `/v1/pubsub/gmail-inbound`: Handles Google Cloud Pub/Sub push notifications carrying
   base64url-encoded RFC 5322 MIME emails or Gmail notification payloads.
3. Enforces strict payload size caps (`max_payload_bytes`), JSON schema validation, and
   fail-closed error handling before delegating to `CoRecursionOrchestrator`.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

from evercursion.corecursion.orchestrator import CoRecursionOrchestrator
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import (
    EvercursionSecurityError,
    ProtocolValidationError,
)


@dataclass(frozen=True, slots=True)
class WebhookResponse:
    """Immutable HTTP response returned by `WebhookRequestHandler`."""

    status_code: int
    body: Dict[str, object]


class WebhookRequestHandler(SecureComponent):
    """Ring-2 HTTP / Cloud Pub/Sub ingress handler for Cloud Run and Cloud Functions."""

    def __init__(
        self,
        *,
        orchestrator: CoRecursionOrchestrator,
        max_payload_bytes: int = 10 * 1024 * 1024,
        expected_pubsub_token: Optional[str] = None,
    ) -> None:
        self._orchestrator: CoRecursionOrchestrator = orchestrator
        self._max_payload_bytes: int = max_payload_bytes
        self._expected_pubsub_token: Optional[str] = expected_pubsub_token

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="webhook_server",
            title="Cloud Run & Gmail Pub/Sub Ingress Webhook Handler",
            ring_level=2,
            source_path="src/evercursion/app/webhook_server.py",
            security_test_path="tests/security/test_sec_webhook_server.py",
            threat_vectors=("B.1", "F.1", "P.1", "A.3"),
            summary=(
                "Mediates HTTP and Google Cloud Pub/Sub push requests on Cloud Run / Cloud Functions. "
                "Enforces strict payload size quotas, optional shared bearer token verification, "
                "strict base64 decoding, and fail-closed error translation without leaking stack traces."
            ),
            enforced_invariants=(
                "Rejects HTTP request bodies exceeding `max_payload_bytes` (HTTP 413) before parsing JSON or MIME.",
                "Verifies `expected_pubsub_token` using constant-time comparison when configured.",
                "Catches `EvercursionSecurityError` and returns structured 403/400 error responses without leaking internal paths or secrets.",
            ),
            residual_risks=(
                "In production on Cloud Run, IAM OIDC push authentication is enforced at the Cloud Run ingress layer in addition to application-level verification.",
            ),
            corecursion_layer="Layer 2: Cloud Run & Zero-Interface Ingress",
            upstream_origin="Evercursion Core",
        )

    def handle_healthz(self) -> WebhookResponse:
        """Verify Ring-0 audit chain integrity and report service health."""
        chain_ok = self._orchestrator.kernel.audit_log.verify_chain()
        return WebhookResponse(
            status_code=200 if chain_ok else 500,
            body={
                "audit_chain_verified": chain_ok,
                "registered_personas": len(self._orchestrator.persona_registry.list_personas()),
                "status": "ok" if chain_ok else "degraded",
            },
        )

    def handle_pubsub_push(
        self,
        raw_body: bytes,
        *,
        query_token: Optional[str] = None,
    ) -> WebhookResponse:
        """Process a Google Cloud Pub/Sub push notification containing a base64-encoded MIME email."""
        import hmac

        if len(raw_body) > self._max_payload_bytes:
            return WebhookResponse(
                status_code=413,
                body={"error": "Payload exceeds maximum allowed size.", "vector_id": "B.1"},
            )

        if self._expected_pubsub_token is not None:
            supplied = (query_token or "").strip()
            if not supplied or not hmac.compare_digest(supplied, self._expected_pubsub_token):
                return WebhookResponse(
                    status_code=401,
                    body={"error": "Unauthorized Pub/Sub push token.", "vector_id": "F.1"},
                )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, Mapping) or "message" not in payload:
                raise ProtocolValidationError(
                    "Missing 'message' object in Pub/Sub push payload.",
                    vector_id="P.1",
                    component_id="webhook_server",
                )
            msg_obj = payload["message"]
            if not isinstance(msg_obj, Mapping) or "data" not in msg_obj:
                raise ProtocolValidationError(
                    "Missing 'message.data' field in Pub/Sub push payload.",
                    vector_id="P.1",
                    component_id="webhook_server",
                )
            b64_data = str(msg_obj["data"]).strip()
            try:
                raw_mime = base64.b64decode(b64_data, validate=True)
            except binascii.Error as exc:
                raise ProtocolValidationError(
                    f"Invalid base64 encoding in 'message.data': {exc}",
                    vector_id="P.1",
                    component_id="webhook_server",
                ) from exc

            result = self._orchestrator.process_raw_email(raw_mime)
            return WebhookResponse(
                status_code=200,
                body={
                    "active_persona": result.active_persona.persona_id,
                    "envelope_id": result.inbound_envelope.envelope_id,
                    "reply_generated": result.outbound_email is not None,
                    "status": "processed",
                    "telos_ride_id": result.telos_ride.id,
                },
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            return WebhookResponse(
                status_code=400,
                body={"error": "Malformed JSON in request body.", "vector_id": "P.1"},
            )
        except EvercursionSecurityError as exc:
            return WebhookResponse(
                status_code=403,
                body={
                    "component_id": exc.component_id,
                    "error": exc.message,
                    "status": "blocked",
                    "vector_id": exc.vector_id,
                },
            )

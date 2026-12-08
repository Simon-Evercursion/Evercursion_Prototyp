"""EmailChannelAdapter: RFC 5322 MIME Email, Attachment Quarantine & Newsletter Gateway.

Implements Step 1 of Evercursion's Zero-Interface architecture:
1. Parses raw RFC 5322 MIME emails (`bytes` or `str`) addressed to any persona identity
   (e.g., `Gotthard014@evercursion.ai` or `Georg014@evercursion.ai`), including
   Google Workspace Catch-All `Delivered-To:` / `X-Original-To:` headers.
2. Evaluates sender authenticity and SPF/DKIM/DMARC headers via Ring-0 `EmailProvenanceGuard`,
   resolving `verified_tenant_id` directly from the authenticated `From:` sender address and
   distinguishing authenticated tenant owners (`TRUSTED_OWNER`) from external newsletters
   (`EXTERNAL_UNTRUSTED`).
3. Inspects attachments in an isolated quarantine directory, running `ArchiveGuard` on any
   `.zip` archives to block ZipBombs and Zip-Slip attacks before the attachment reaches the
   tenant vault or intelligence core.
4. Extracts Zero-Interface `ProtocolDirectives` (`@mode:hegel`, `@model:qwen3.6-flash`,
   `@share:+B19`, `@attach:md`, `@subscribe:...`) only when provenance permits.
5. Formats warm, friendly, threaded RFC 5322 `EmailMessage` replies (with `In-Reply-To`,
   `References`, persona display name, and generated file attachments) ready for SMTP
   (`Mailpit` in local dev) or Google Workspace / Gmail API delivery in production.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import os
import secrets
import shutil
import smtplib
import tempfile
from dataclasses import dataclass
from email.message import EmailMessage
from typing import FrozenSet, List, Optional, Tuple

from evercursion.protocol.address import PersonaAddress
from evercursion.protocol.channels.base import ChannelAdapter
from evercursion.protocol.directives import DirectiveParser
from evercursion.protocol.envelope import (
    AttachmentPayload,
    ChannelType,
    EvercursionEnvelope,
)
from evercursion.security.component import ComponentSecurityAssessment
from evercursion.security.exceptions import (
    ArchiveSecurityError,
    EmailProvenanceError,
    ProtocolValidationError,
)
from evercursion.security.guards.archive_guard import ArchiveGuard
from evercursion.security.guards.credential_guard import CredentialGuard
from evercursion.security.guards.email_provenance_guard import (
    EmailAuthenticationHeaders,
    EmailProvenanceGuard,
)
from evercursion.security.guards.network_guard import NetworkGuard, ValidatedEndpoint


@dataclass(frozen=True, slots=True)
class OutboundEmailPackage:
    """Immutable outbound email package containing the `EvercursionEnvelope` and RFC 5322 MIME bytes."""

    envelope: EvercursionEnvelope
    mime_message: EmailMessage
    raw_mime_bytes: bytes


class EmailChannelAdapter(ChannelAdapter):
    """Zero-Interface Email Adapter mediating MIME emails, attachments, and newsletter subscriptions."""

    def __init__(
        self,
        *,
        provenance_guard: EmailProvenanceGuard,
        archive_guard: Optional[ArchiveGuard] = None,
        credential_guard: Optional[CredentialGuard] = None,
        network_guard: Optional[NetworkGuard] = None,
        directive_parser: Optional[DirectiveParser] = None,
        expected_domain: str = "evercursion.ai",
        max_attachment_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        self._provenance_guard: EmailProvenanceGuard = provenance_guard
        self._archive_guard: ArchiveGuard = archive_guard or ArchiveGuard()
        self._credential_guard: CredentialGuard = credential_guard or CredentialGuard()
        self._network_guard: NetworkGuard = network_guard or NetworkGuard()
        self._directive_parser: DirectiveParser = directive_parser or DirectiveParser()
        self._expected_domain: str = expected_domain.strip().lower()
        self._max_attachment_bytes: int = max_attachment_bytes

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="email_channel_adapter",
            title="Zero-Interface RFC 5322 Email, Attachment Quarantine & Newsletter Adapter",
            ring_level=2,
            source_path="src/evercursion/protocol/channels/email_adapter.py",
            security_test_path="tests/security/test_sec_email_channel_adapter.py",
            threat_vectors=("B.1", "B.2", "C.1", "C.2", "D.2", "F.1", "F.2", "P.1"),
            summary=(
                "Translates inbound and outbound RFC 5322 MIME emails into `EvercursionEnvelope` "
                "objects. Enforces SPF/DKIM/DMARC provenance via `EmailProvenanceGuard`, quarantines "
                "and scans `.zip` attachments with `ArchiveGuard`, prevents SMTP header CRLF injection, "
                "enforces outbound DLP via `CredentialGuard`, and validates newsletter subscription "
                "URLs via `NetworkGuard`."
            ),
            enforced_invariants=(
                "Rejects CR/LF characters in email subjects, sender addresses, and recipient headers to defeat SMTP header injection.",
                "Passes every inbound email through `EmailProvenanceGuard.inspect_inbound_email` before extracting directives.",
                "Quarantines `.zip` attachments in an isolated temporary directory and verifies them with `ArchiveGuard.safe_extract_zip` before admitting them into `EvercursionEnvelope`.",
                "Scans all outbound email bodies and generated attachments with `CredentialGuard.assert_no_cleartext_secrets`.",
                "Validates all autonomous newsletter subscription URLs via `NetworkGuard.validate_url_target` (HTTPS TLS 1.3 + Anti-SSRF).",
            ),
            residual_risks=(
                "Live SMTP/Gmail delivery requires network credentials injected from Secret Manager at runtime.",
            ),
            corecursion_layer="Layer 2: Zero-Interface Protocol Adapter",
            upstream_origin="Evercursion Core / ActiveSecHarness",
        )

    @property
    def channel_type(self) -> ChannelType:
        return ChannelType.EMAIL

    @staticmethod
    def _assert_no_header_crlf(value: str, field_name: str) -> None:
        if "\r" in value or "\n" in value or "\x00" in value:
            raise ProtocolValidationError(
                f"CRLF or null-byte header injection detected in '{field_name}'.",
                vector_id="P.1",
                component_id="email_channel_adapter",
            )

    def parse_raw_mime_email(
        self,
        raw_mime: bytes | str,
        *,
        federated_peer_emails: FrozenSet[str] = frozenset(),
    ) -> EvercursionEnvelope:
        """Parse a raw RFC 5322 email into a provenance-verified `EvercursionEnvelope`."""
        if isinstance(raw_mime, str):
            msg = email.message_from_string(raw_mime, policy=email.policy.default)
        else:
            msg = email.message_from_bytes(raw_mime, policy=email.policy.default)

        raw_from = str(msg.get("From", "")).strip()
        # Support Google Workspace Catch-All routing headers (`Delivered-To` / `X-Original-To` / `To`)
        raw_to = (
            str(msg.get("Delivered-To", "")).strip()
            or str(msg.get("X-Original-To", "")).strip()
            or str(msg.get("To", "")).strip()
        )
        raw_subject = str(msg.get("Subject", "")).strip()
        self._assert_no_header_crlf(raw_from, "From")
        self._assert_no_header_crlf(raw_to, "To")
        self._assert_no_header_crlf(raw_subject, "Subject")

        _, sender_email = email.utils.parseaddr(raw_from)
        sender_email = sender_email.strip().lower()
        if not sender_email or "@" not in sender_email:
            raise EmailProvenanceError(
                f"Missing or invalid From address in MIME email: '{raw_from}'.",
                vector_id="F.1",
                component_id="email_channel_adapter",
            )

        persona_addr = PersonaAddress.parse(raw_to, expected_domain=self._expected_domain)

        # Parse Authentication-Results header (SPF / DKIM / DMARC) and List-Unsubscribe
        auth_results = str(msg.get("Authentication-Results", "")).lower()
        spf_pass = "spf=fail" not in auth_results and "spf=softfail" not in auth_results
        dkim_pass = "dkim=fail" not in auth_results
        dmarc_pass = "dmarc=fail" not in auth_results
        list_unsub = str(msg.get("List-Unsubscribe", "")).strip()
        precedence = str(msg.get("Precedence", "")).strip().lower()
        is_newsletter = bool(list_unsub) or precedence in ("bulk", "list")

        body_plain, attachments = self._extract_body_and_attachments(msg)

        auth_headers = EmailAuthenticationHeaders(
            sender_email=sender_email,
            recipient_email=persona_addr.address,
            spf_pass=spf_pass,
            dkim_pass=dkim_pass,
            dmarc_pass=dmarc_pass,
            is_newsletter=is_newsletter,
            list_unsubscribe_header=list_unsub,
        )
        verdict = self._provenance_guard.inspect_inbound_email(
            auth_headers=auth_headers,
            raw_subject=raw_subject,
            raw_body=body_plain,
            federated_peer_emails=federated_peer_emails,
        )

        directives = self._directive_parser.parse(
            verdict.sanitized_subject,
            verdict.sanitized_body,
            allow_control_directives=verdict.allow_control_directives,
        )

        msg_id = str(msg.get("Message-ID", "")).strip() or f"<msg_{secrets.token_hex(8)}@{persona_addr.domain}>"
        in_reply_to = str(msg.get("In-Reply-To", "")).strip() or None
        raw_refs = str(msg.get("References", "")).strip()
        references = tuple(r for r in raw_refs.split() if r)
        if not references and in_reply_to:
            references = (in_reply_to,)

        date_hdr = str(msg.get("Date", "")).strip()
        timestamp_utc: Optional[float] = None
        if date_hdr:
            try:
                parsed_dt = email.utils.parsedate_to_datetime(date_hdr)
                timestamp_utc = parsed_dt.timestamp()
            except (TypeError, ValueError):
                timestamp_utc = None

        return EvercursionEnvelope.create_new(
            channel=ChannelType.EMAIL,
            sender_address=sender_email,
            verified_tenant_id=verdict.tenant_id,
            persona_address=persona_addr,
            subject=verdict.sanitized_subject,
            body_plain=verdict.sanitized_body,
            message_id=msg_id,
            in_reply_to=in_reply_to,
            references=references,
            directives=directives,
            attachments=attachments,
            information_class=verdict.information_class,
            sender_role=verdict.sender_role,
            timestamp_utc=timestamp_utc,
        )

    def _extract_body_and_attachments(
        self,
        msg: email.message.Message,
    ) -> Tuple[str, Tuple[AttachmentPayload, ...]]:
        body_parts: List[str] = []
        attachments: List[AttachmentPayload] = []

        if msg.is_multipart():
            for part in msg.walk():
                if part.is_multipart():
                    continue
                disp = str(part.get_content_disposition() or "")
                filename = part.get_filename()
                ctype = part.get_content_type()
                payload_bytes = part.get_payload(decode=True) or b""

                if filename or disp == "attachment":
                    safe_att = self._validate_and_quarantine_attachment(
                        filename=filename or "attachment.bin",
                        content_type=ctype,
                        raw_bytes=payload_bytes,
                    )
                    attachments.append(safe_att)
                elif ctype == "text/plain":
                    charset = part.get_content_charset() or "utf-8"
                    body_parts.append(payload_bytes.decode(charset, errors="replace"))
        else:
            payload_bytes = msg.get_payload(decode=True)
            if payload_bytes is not None:
                charset = msg.get_content_charset() or "utf-8"
                body_parts.append(payload_bytes.decode(charset, errors="replace"))
            else:
                body_parts.append(str(msg.get_payload() or ""))

        return ("\n".join(body_parts).strip(), tuple(attachments))

    def _validate_and_quarantine_attachment(
        self,
        *,
        filename: str,
        content_type: str,
        raw_bytes: bytes,
    ) -> AttachmentPayload:
        if len(raw_bytes) > self._max_attachment_bytes:
            raise ArchiveSecurityError(
                f"Attachment '{filename}' size ({len(raw_bytes)} bytes) exceeds maximum allowed ({self._max_attachment_bytes} bytes).",
                vector_id="B.1",
                component_id="email_channel_adapter",
            )
        att = AttachmentPayload(
            filename=filename,
            content_type=content_type,
            raw_bytes=raw_bytes,
        )
        # If the attachment is a ZIP archive, verify it deterministically via Ring-0 ArchiveGuard
        if att.filename.lower().endswith(".zip") or content_type == "application/zip":
            quarantine_root = tempfile.mkdtemp(prefix="evercursion_email_q_")
            try:
                os.chmod(quarantine_root, 0o700)
                zip_file = os.path.join(quarantine_root, "inbound.zip")
                extract_dir = os.path.join(quarantine_root, "extracted")
                with open(zip_file, "wb") as fh:
                    fh.write(raw_bytes)
                self._archive_guard.safe_extract_zip(zip_file, extract_dir)
            finally:
                shutil.rmtree(quarantine_root, ignore_errors=True)
        return att

    def build_reply_envelope(
        self,
        *,
        inbound: EvercursionEnvelope,
        reply_body: str,
        active_persona_name: str,
        active_version_code: str,
        generated_attachments: Tuple[AttachmentPayload, ...] = (),
    ) -> EvercursionEnvelope:
        """Construct a threaded outbound `EvercursionEnvelope` replying to `inbound`."""
        self._credential_guard.assert_no_cleartext_secrets(reply_body)
        for att in generated_attachments:
            if att.content_type.startswith("text/") or att.filename.endswith((".md", ".txt", ".json")):
                self._credential_guard.assert_no_cleartext_secrets(
                    att.raw_bytes.decode("utf-8", errors="replace")
                )

        reply_persona_addr = inbound.persona_address.with_philosopher(
            active_persona_name,
            active_version_code,
        )
        reply_subject = (
            inbound.subject
            if inbound.subject.lower().startswith("re:")
            else f"Re: {inbound.subject}"
        )
        new_refs = tuple(dict.fromkeys((*inbound.references, inbound.message_id)))
        return EvercursionEnvelope.create_new(
            channel=ChannelType.EMAIL,
            sender_address=reply_persona_addr.address,
            verified_tenant_id=inbound.verified_tenant_id,
            persona_address=reply_persona_addr,
            subject=reply_subject,
            body_plain=reply_body,
            thread_id=inbound.thread_id,
            in_reply_to=inbound.message_id,
            references=new_refs,
            attachments=generated_attachments,
            information_class=inbound.information_class,
            sender_role="AI_PERSONA_REPLY",
        )

    def compose_outbound_email(
        self,
        *,
        inbound: EvercursionEnvelope,
        reply_body: str,
        active_persona_name: str,
        active_version_code: str,
        generated_attachments: Tuple[AttachmentPayload, ...] = (),
    ) -> OutboundEmailPackage:
        """Build a complete RFC 5322 `EmailMessage` and `EvercursionEnvelope` for delivery."""
        reply_env = self.build_reply_envelope(
            inbound=inbound,
            reply_body=reply_body,
            active_persona_name=active_persona_name,
            active_version_code=active_version_code,
            generated_attachments=generated_attachments,
        )
        self._assert_no_header_crlf(inbound.sender_address, "To")
        self._assert_no_header_crlf(reply_env.subject, "Subject")

        mime = EmailMessage()
        display_from = f'"{active_persona_name} (Evercursion v{active_version_code})" <{reply_env.persona_address.address}>'
        mime["From"] = display_from
        mime["To"] = inbound.sender_address
        mime["Subject"] = reply_env.subject
        mime["Message-ID"] = reply_env.message_id
        mime["Date"] = email.utils.formatdate(reply_env.timestamp_utc, usegmt=True)
        if reply_env.in_reply_to:
            mime["In-Reply-To"] = reply_env.in_reply_to
        if reply_env.references:
            mime["References"] = " ".join(reply_env.references)

        mime.set_content(reply_body)

        for att in generated_attachments:
            maintype, _, subtype = att.content_type.partition("/")
            mime.add_attachment(
                att.raw_bytes,
                maintype=maintype or "application",
                subtype=subtype or "octet-stream",
                filename=att.filename,
            )

        return OutboundEmailPackage(
            envelope=reply_env,
            mime_message=mime,
            raw_mime_bytes=mime.as_bytes(),
        )

    def send_via_smtp(
        self,
        package: OutboundEmailPackage,
        *,
        smtp_host: str = "127.0.0.1",
        smtp_port: int = 1025,
        use_tls: bool = False,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> None:
        """Deliver an `OutboundEmailPackage` via SMTP (local Mailpit in dev or Workspace relay in prod)."""
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10.0) as client:
            if use_tls:
                ctx = NetworkGuard.create_hardened_tls_context()
                client.starttls(context=ctx)
            if username and password:
                client.login(username, password)
            client.send_message(package.mime_message)

    def validate_newsletter_subscription(
        self,
        *,
        persona_address: PersonaAddress,
        subscription_url: str,
    ) -> ValidatedEndpoint:
        """Validate an autonomous newsletter subscription target via Ring-0 `NetworkGuard`."""
        self._assert_no_header_crlf(subscription_url, "subscription_url")
        return self._network_guard.validate_url_target(subscription_url)

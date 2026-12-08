"""Universal Zero-Interface Protocol Envelope (`src/evercursion/protocol/envelope.py`).

Every communication event—whether originating from classic Email (Step 1), future
Telegram/WhatsApp bots, a Web frontend, or AI-to-AI bot channels—is normalized into
an immutable `EvercursionEnvelope` before entering the Co-Recursion intelligence core.
"""

from __future__ import annotations

import enum
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Optional, Tuple

from evercursion.protocol.address import PersonaAddress
from evercursion.protocol.directives import ProtocolDirectives
from evercursion.security.capability_token import InformationClass
from evercursion.security.exceptions import ProtocolValidationError


class ChannelType(str, enum.Enum):
    """Supported and extensible transport channels for the Zero-Interface protocol."""

    EMAIL = "EMAIL"
    TELEGRAM = "TELEGRAM"
    WHATSAPP = "WHATSAPP"
    WEB = "WEB"
    AI_BOT = "AI_BOT"


@dataclass(frozen=True, slots=True)
class AttachmentPayload:
    """Immutable, SHA-256-fingerprinted attachment carried by an `EvercursionEnvelope`."""

    filename: str
    content_type: str
    raw_bytes: bytes
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        clean_name = self.filename.strip()
        if not clean_name or "/" in clean_name or "\\" in clean_name or ".." in clean_name or "\x00" in clean_name:
            raise ProtocolValidationError(
                f"Unsafe attachment filename rejected: '{self.filename}'.",
                vector_id="B.2",
                component_id="protocol_envelope",
            )
        if not self.sha256_digest:
            digest = hashlib.sha256(self.raw_bytes).hexdigest()
            object.__setattr__(self, "sha256_digest", digest)


@dataclass(frozen=True, slots=True)
class EvercursionEnvelope:
    """Universal, immutable communication envelope across all Zero-Interface channels.

    Captures the essential interaction primitives:
    - Who (`sender_address`, `verified_tenant_id`, `sender_role`)
    - Which AI Persona (`persona_address`, e.g., `Gotthard014@evercursion.ai`)
    - When (`timestamp_utc`)
    - Topic & Thread (`subject`, `thread_id`, `message_id`, `in_reply_to`, `references`)
    - Content (`body_plain`, `attachments`)
    - Zero-Interface Steering (`directives`)
    - Ring-0 Security Provenance (`information_class`)
    """

    envelope_id: str
    channel: ChannelType
    sender_address: str
    verified_tenant_id: str
    persona_address: PersonaAddress
    timestamp_utc: float
    subject: str
    body_plain: str
    thread_id: str
    message_id: str
    in_reply_to: Optional[str] = None
    references: Tuple[str, ...] = ()
    directives: ProtocolDirectives = field(default_factory=ProtocolDirectives)
    attachments: Tuple[AttachmentPayload, ...] = ()
    information_class: InformationClass = InformationClass.TRUSTED
    sender_role: str = "TRUSTED_OWNER"

    @classmethod
    def create_new(
        cls,
        *,
        channel: ChannelType,
        sender_address: str,
        verified_tenant_id: str,
        persona_address: PersonaAddress,
        subject: str,
        body_plain: str,
        thread_id: Optional[str] = None,
        message_id: Optional[str] = None,
        in_reply_to: Optional[str] = None,
        references: Tuple[str, ...] = (),
        directives: Optional[ProtocolDirectives] = None,
        attachments: Tuple[AttachmentPayload, ...] = (),
        information_class: InformationClass = InformationClass.TRUSTED,
        sender_role: str = "TRUSTED_OWNER",
        timestamp_utc: Optional[float] = None,
    ) -> EvercursionEnvelope:
        """Factory helper constructing a validated `EvercursionEnvelope` with defaults."""
        env_id = f"env_{secrets.token_hex(10)}"
        msg_id = message_id or f"<{env_id}@{persona_address.domain}>"
        resolved_thread = thread_id or (references[0] if references else msg_id)
        ts = round(timestamp_utc if timestamp_utc is not None else time.time(), 6)
        return cls(
            envelope_id=env_id,
            channel=channel,
            sender_address=sender_address.strip().lower(),
            verified_tenant_id=verified_tenant_id.strip(),
            persona_address=persona_address,
            timestamp_utc=ts,
            subject=subject.strip(),
            body_plain=body_plain,
            thread_id=resolved_thread,
            message_id=msg_id,
            in_reply_to=in_reply_to,
            references=references,
            directives=directives or ProtocolDirectives(),
            attachments=attachments,
            information_class=information_class,
            sender_role=sender_role,
        )

"""Abstract Zero-Interface ChannelAdapter base contract (`src/evercursion/protocol/channels/base.py`).

All communication platforms (Email in Step 1, and future Telegram, WhatsApp, Web UI, or
AI-to-AI bot channels) implement `ChannelAdapter`, ensuring that the Co-Recursion core
operates exclusively on `EvercursionEnvelope` instances.
"""

from __future__ import annotations

from abc import abstractmethod
from typing import Tuple

from evercursion.protocol.envelope import AttachmentPayload, ChannelType, EvercursionEnvelope
from evercursion.security.component import SecureComponent


class ChannelAdapter(SecureComponent):
    """Abstract base class for Zero-Interface channel adapters."""

    @property
    @abstractmethod
    def channel_type(self) -> ChannelType:
        """Return the `ChannelType` handled by this adapter."""

    @abstractmethod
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

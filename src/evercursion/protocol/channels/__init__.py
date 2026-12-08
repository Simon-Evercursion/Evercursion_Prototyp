"""Zero-Interface Channel Adapters (`src/evercursion/protocol/channels/`)."""

from __future__ import annotations

from evercursion.protocol.channels.base import ChannelAdapter
from evercursion.protocol.channels.email_adapter import (
    EmailChannelAdapter,
    OutboundEmailPackage,
)

__all__ = ["ChannelAdapter", "EmailChannelAdapter", "OutboundEmailPackage"]

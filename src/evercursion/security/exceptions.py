"""Strict fail-closed security exception hierarchy for Evercursion.

Every security, tenant-isolation, provenance, or protocol check in `evercursionProto`
fails closed by raising a specific subclass of `EvercursionSecurityError` carrying
structured threat vector and component metadata for the Ring-0 hash-chained audit log.
"""

from __future__ import annotations


class EvercursionSecurityError(Exception):
    """Base exception for all security, provenance, and scope violations in Evercursion."""

    def __init__(
        self,
        message: str,
        *,
        vector_id: str = "UNKNOWN",
        component_id: str = "security_core",
    ) -> None:
        super().__init__(message)
        self.message: str = message
        self.vector_id: str = vector_id
        self.component_id: str = component_id

    def __str__(self) -> str:
        return f"[{self.component_id}:{self.vector_id}] {self.message}"


class CapabilityViolationError(EvercursionSecurityError):
    """Raised when a capability token is invalid, expired, tainted, forged, or violates attenuation."""


class AuditIntegrityError(EvercursionSecurityError):
    """Raised when tampering, deletion, reordering, or signature forgery is detected in the audit log."""


class ArchiveSecurityError(EvercursionSecurityError):
    """Raised when an attachment archive triggers ZipBomb, Zip-Slip, or special-file guards."""


class CredentialSecurityError(EvercursionSecurityError):
    """Raised when a password fails entropy/dictionary checks or when cleartext secrets are detected."""


class NetworkSecurityError(EvercursionSecurityError):
    """Raised when a network or newsletter request violates TLS 1.3, allowlists, or Anti-SSRF IP checks."""


class TenantScopeViolationError(EvercursionSecurityError):
    """Raised when an operation attempts to access files or Telos-Line nodes outside authorized tenant scopes."""


class EmailProvenanceError(EvercursionSecurityError):
    """Raised when an inbound/outbound email fails authentication, spoofs ownership, or attempts tainted escalation."""


class ProtocolValidationError(EvercursionSecurityError):
    """Raised when a persona address, protocol directive, or envelope fails strict schema validation."""


class ModelSecurityError(EvercursionSecurityError):
    """Raised when LLM provider configuration, role routing, or output validation fails."""


class WikiSecurityError(EvercursionSecurityError):
    """Raised when Karpathy Wiki AST verification, source hash integrity, or synchronization fails."""

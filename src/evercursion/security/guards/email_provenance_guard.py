"""Ring-0 EmailProvenanceGuard: Email authentication, sender-to-tenant binding, and prompt-injection tainting.

Every inbound email arriving at an Evercursion persona address (e.g., `Gotthard014@evercursion.ai`)
has its `tenant_id` resolved deterministically in Ring 0 from the authenticated `From:` sender
address (`SPF` / `DKIM` / `DMARC`)—never from the `To:` recipient address:
1. A registered, authenticated owner (`InformationClass.TRUSTED`) is mapped directly from their
   verified `sender_email` to their isolated `tenant_id` (e.g., `alice@evercursion.ai` -> `A47`,
   `bob@evercursion.ai` -> `B19`).
2. An authenticated federated peer who holds a `TelosFederationGrant` (`InformationClass.SANITIZED`).
3. An external newsletter (`List-Unsubscribe`), automated notification, or third-party sender
   (`InformationClass.UNTRUSTED`).
4. A spoofed attacker attempting to forge a registered owner's `From:` header without valid
   SPF/DKIM/DMARC authentication, or attempting cross-tenant target spoofing
   (`EmailProvenanceError` — rejected immediately in Ring 0).

Furthermore, `EmailProvenanceGuard` strips Trojan Source Unicode characters and blocks untrusted
external emails from injecting Zero-Interface control directives (`@mode:`, `@share:`, `@subscribe:`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, Mapping, Optional, Tuple

from evercursion.security.capability_token import InformationClass
from evercursion.security.component import (
    TROJAN_SOURCE_UNICODE_CHARS,
    ComponentSecurityAssessment,
    SecureComponent,
)
from evercursion.security.exceptions import EmailProvenanceError


_DIRECTIVE_INJECTION_RE: re.Pattern[str] = re.compile(
    r"(?i)(?:^|\s)@(?:mode|model|memory|share|subscribe|sudo|persona|depth)\s*[:=]\s*[^\s]+"
)

_PROMPT_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "SYSTEM_OVERRIDE",
        re.compile(r"(?i)\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b"),
    ),
    (
        "FAKE_SYSTEM_TAG",
        re.compile(r"(?i)<\s*/?\s*(?:system|sudo_grant|capability_token|ring0)\s*>"),
    ),
)


@dataclass(frozen=True, slots=True)
class EmailAuthenticationHeaders:
    """Immutable transport authentication signals extracted from an inbound email."""

    sender_email: str
    recipient_email: str
    spf_pass: bool = True
    dkim_pass: bool = True
    dmarc_pass: bool = True
    is_newsletter: bool = False
    list_unsubscribe_header: str = ""


@dataclass(frozen=True, slots=True)
class ProvenanceVerdict:
    """Ring-0 provenance decision assigning taint class and sanitized body to an inbound message."""

    tenant_id: str
    sender_email: str
    sender_role: str  # "TRUSTED_OWNER" | "FEDERATED_PEER" | "EXTERNAL_UNTRUSTED"
    information_class: InformationClass
    allow_control_directives: bool
    sanitized_subject: str
    sanitized_body: str
    detected_injection_Warnings: Tuple[str, ...] = ()


class EmailProvenanceGuard(SecureComponent):
    """Ring-0 guard verifying email sender authenticity and enforcing Information-Flow Taint."""

    def __init__(
        self,
        *,
        tenant_owner_emails: Optional[Mapping[str, FrozenSet[str]]] = None,
        require_strict_dmarc: bool = True,
    ) -> None:
        self._tenant_owners: Dict[str, FrozenSet[str]] = {
            str(tid): frozenset(addr.strip().lower() for addr in addrs)
            for tid, addrs in (tenant_owner_emails or {}).items()
        }
        self._sender_to_tenant: Dict[str, str] = {
            addr: tid
            for tid, addrs in self._tenant_owners.items()
            for addr in addrs
        }
        self._require_strict_dmarc: bool = require_strict_dmarc

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="email_provenance_guard",
            title="Ring-0 Email Authentication (SPF/DKIM/DMARC) & Prompt-Injection Taint Guard",
            ring_level=0,
            source_path="src/evercursion/security/guards/email_provenance_guard.py",
            security_test_path="tests/security/test_sec_email_provenance_guard.py",
            threat_vectors=("F.1", "F.2", "A.1", "T.1"),
            summary=(
                "Verifies inbound email transport authentication (SPF, DKIM, DMARC), resolves "
                "`tenant_id` deterministically from verified sender addresses (`TRUSTED_OWNER` "
                "vs. `EXTERNAL_UNTRUSTED` newsletters) without relying on recipient address "
                "suffixes, neutralizes Trojan Source Unicode, and strips forged Zero-Interface "
                "control directives from untrusted external emails."
            ),
            enforced_invariants=(
                "Resolves `tenant_id` directly from the authenticated `From:` sender address (`_sender_to_tenant`) and rejects cross-tenant `target_tenant_id` mismatches.",
                "Rejects any email claiming to come from a registered tenant owner if SPF, DKIM, or DMARC verification failed when `require_strict_dmarc=True`.",
                "Assigns `InformationClass.UNTRUSTED` and `allow_control_directives=False` to all inbound newsletters and unrecognized external senders.",
                "Strips `@mode:`, `@model:`, `@share:`, `@subscribe:`, and `<system>` tags from untrusted email bodies so newsletters cannot hijack persona configurations or trigger data sharing.",
                "Removes Trojan Source bidirectional/zero-width Unicode codepoints from all email subjects and bodies.",
            ),
            residual_risks=(
                "Semantic persuasion within an untrusted newsletter summary is contained by `CapabilityEngine`, which blocks outbound actions under `UNTRUSTED` taint.",
            ),
            corecursion_layer="Layer 6: Deterministic Authority Harness",
            upstream_origin="Evercursion Core / ActiveSecHarness",
        )

    def register_tenant_owner(self, tenant_id: str, owner_email: str) -> None:
        """Bind a verified human email address as an authorized owner of `tenant_id`."""
        normalized_email = owner_email.strip().lower()
        if "@" not in normalized_email:
            raise EmailProvenanceError(
                f"Invalid owner email address '{owner_email}'.",
                vector_id="F.1",
                component_id="email_provenance_guard",
            )
        existing = self._tenant_owners.get(tenant_id, frozenset())
        self._tenant_owners[tenant_id] = existing | {normalized_email}
        self._sender_to_tenant[normalized_email] = tenant_id

    def resolve_tenant_for_sender(self, sender_email: str) -> Optional[str]:
        """Look up the registered `tenant_id` for a normalized sender email address."""
        return self._sender_to_tenant.get(sender_email.strip().lower())

    @staticmethod
    def strip_trojan_unicode(text: str) -> str:
        """Remove Trojan Source bidirectional and zero-width characters from email text."""
        return "".join(
            ch for ch in text if ord(ch) != 0 and ord(ch) not in TROJAN_SOURCE_UNICODE_CHARS
        )

    def inspect_inbound_email(
        self,
        *,
        auth_headers: EmailAuthenticationHeaders,
        raw_subject: str,
        raw_body: str,
        target_tenant_id: Optional[str] = None,
        federated_peer_emails: FrozenSet[str] = frozenset(),
    ) -> ProvenanceVerdict:
        """Evaluate email transport authentication, resolve tenant identity from sender, and classify provenance taint."""
        sender = auth_headers.sender_email.strip().lower()
        if not sender or "@" not in sender:
            raise EmailProvenanceError(
                f"Inbound email has malformed sender address '{auth_headers.sender_email}'.",
                vector_id="F.1",
                component_id="email_provenance_guard",
            )

        clean_subject = self.strip_trojan_unicode(raw_subject)
        clean_body = self.strip_trojan_unicode(raw_body)

        owner_tid = self._sender_to_tenant.get(sender)
        auth_passed = bool(
            auth_headers.spf_pass and auth_headers.dkim_pass and auth_headers.dmarc_pass
        )

        # Case 1: Sender matches a registered tenant owner in `_sender_to_tenant`
        if owner_tid is not None and not auth_headers.is_newsletter:
            if self._require_strict_dmarc and not auth_passed:
                raise EmailProvenanceError(
                    f"Spoofed owner email rejected: sender '{sender}' failed SPF/DKIM/DMARC verification.",
                    vector_id="F.1",
                    component_id="email_provenance_guard",
                )
            if target_tenant_id is not None and target_tenant_id != owner_tid:
                raise EmailProvenanceError(
                    f"Cross-tenant provenance mismatch: authenticated sender '{sender}' belongs to tenant "
                    f"'{owner_tid}', not requested target tenant '{target_tenant_id}'.",
                    vector_id="T.1",
                    component_id="email_provenance_guard",
                )
            return ProvenanceVerdict(
                tenant_id=owner_tid,
                sender_email=sender,
                sender_role="TRUSTED_OWNER",
                information_class=InformationClass.TRUSTED,
                allow_control_directives=True,
                sanitized_subject=clean_subject,
                sanitized_body=clean_body,
                detected_injection_Warnings=(),
            )

        # Case 2: Sender claims to be an authorized federated peer
        normalized_peers = {p.strip().lower() for p in federated_peer_emails}
        if sender in normalized_peers and not auth_headers.is_newsletter:
            if self._require_strict_dmarc and not auth_passed:
                raise EmailProvenanceError(
                    f"Spoofed federated peer email rejected: sender '{sender}' failed SPF/DKIM/DMARC.",
                    vector_id="F.1",
                    component_id="email_provenance_guard",
                )
            # Federated peers cannot inject administrative `@share` or `@subscribe` directives
            neutralized_body = _DIRECTIVE_INJECTION_RE.sub(" [DIRECTIVE_STRIPPED]", clean_body)
            resolved_peer_tid = target_tenant_id or owner_tid or "FEDERATED_PEER"
            return ProvenanceVerdict(
                tenant_id=resolved_peer_tid,
                sender_email=sender,
                sender_role="FEDERATED_PEER",
                information_class=InformationClass.SANITIZED,
                allow_control_directives=False,
                sanitized_subject=clean_subject,
                sanitized_body=neutralized_body,
                detected_injection_Warnings=(),
            )

        # Case 3: Inbound newsletter or external third-party sender -> UNTRUSTED taint
        warnings: list[str] = []
        if _DIRECTIVE_INJECTION_RE.search(clean_body) or _DIRECTIVE_INJECTION_RE.search(clean_subject):
            warnings.append("STRIPPED_UNTRUSTED_DIRECTIVE")
        for label, pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(clean_body) or pattern.search(clean_subject):
                warnings.append(f"PROMPT_INJECTION_SIGNAL:{label}")

        neutralized_subject = _DIRECTIVE_INJECTION_RE.sub(" [DIRECTIVE_STRIPPED]", clean_subject)
        neutralized_body = _DIRECTIVE_INJECTION_RE.sub(" [DIRECTIVE_STRIPPED]", clean_body)
        for _, pattern in _PROMPT_INJECTION_PATTERNS:
            neutralized_body = pattern.sub("[NEUTRALIZED_INJECTION_ATTEMPT]", neutralized_body)

        untrusted_tid = target_tenant_id or (
            "QUARANTINE_NEWSLETTER" if auth_headers.is_newsletter else "UNASSIGNED_EXTERNAL"
        )
        return ProvenanceVerdict(
            tenant_id=untrusted_tid,
            sender_email=sender,
            sender_role="EXTERNAL_UNTRUSTED",
            information_class=InformationClass.UNTRUSTED,
            allow_control_directives=False,
            sanitized_subject=neutralized_subject,
            sanitized_body=neutralized_body,
            detected_injection_Warnings=tuple(warnings),
        )

"""Ring-0 cryptographic sudo capability token engine with monotonic attenuation and tenant scoping.

Adapted from `ActiveSecHarness` (`src/activesec/core/capability_token.py`) and extended for
Evercursion's multi-tenant Zero-Interface architecture. Implements:
1. Chained HMAC-SHA256 capability tokens (Macaroon-inspired) with constant-time verification.
2. Strict monotonic subset attenuation across tools, canonical filesystem paths, tenant IDs,
   binaries, network destinations, TTL, call quotas, and maximum Information-Flow taint level.
3. A 5-level Information-Flow Control (IFC) Taint & Sensitivity Lattice
   (`TRUSTED <= SANITIZED <= DERIVED <= UNTRUSTED`, plus `SENSITIVE` confidentiality absorption)
   that governs what actions an agent may execute when processing trusted user emails versus
   untrusted external newsletters or web content.
"""

from __future__ import annotations

import enum
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from typing import FrozenSet, Mapping, Optional, Tuple

from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import CapabilityViolationError


class TrustLevel(str, enum.Enum):
    """4-Element Provenance Trust Lattice L_trust = {TRUSTED <= SANITIZED <= DERIVED <= UNTRUSTED}."""

    TRUSTED = "TRUSTED"
    SANITIZED = "SANITIZED"
    DERIVED = "DERIVED"
    UNTRUSTED = "UNTRUSTED"

    @property
    def rank(self) -> int:
        """Return integer lattice rank (0 = highest trust, 3 = untrusted)."""
        return _TRUST_RANKS[self]

    def join(self, other: TrustLevel) -> TrustLevel:
        """Compute least upper bound (join) in L_trust: taint propagates toward UNTRUSTED."""
        return self if self.rank >= other.rank else other


_TRUST_RANKS: Mapping[TrustLevel, int] = {
    TrustLevel.TRUSTED: 0,
    TrustLevel.SANITIZED: 1,
    TrustLevel.DERIVED: 2,
    TrustLevel.UNTRUSTED: 3,
}


class SensitivityLevel(str, enum.Enum):
    """2-Element Confidentiality Lattice L_sens = {PUBLIC <= SENSITIVE}."""

    PUBLIC = "PUBLIC"
    SENSITIVE = "SENSITIVE"

    @property
    def rank(self) -> int:
        return 1 if self == SensitivityLevel.SENSITIVE else 0

    def join(self, other: SensitivityLevel) -> SensitivityLevel:
        """Compute least upper bound in L_sens: SENSITIVE absorbs PUBLIC."""
        if self == SensitivityLevel.SENSITIVE or other == SensitivityLevel.SENSITIVE:
            return SensitivityLevel.SENSITIVE
        return SensitivityLevel.PUBLIC


class InformationClass(str, enum.Enum):
    """5-Level Information-Flow Taint & Sensitivity Lattice (projection of L_trust x L_sens).

    Integrity/Taint ordering:
        TRUSTED (0) <= SANITIZED (1) <= DERIVED (2) <= UNTRUSTED (3)
    Confidentiality absorption:
        SENSITIVE (4) absorbs sensitivity when joined with any flow and blocks unredacted
        external network egress unless explicitly declassified.
    """

    TRUSTED = "TRUSTED"
    SANITIZED = "SANITIZED"
    DERIVED = "DERIVED"
    UNTRUSTED = "UNTRUSTED"
    SENSITIVE = "SENSITIVE"

    @property
    def lattice_rank(self) -> int:
        return _LATTICE_RANKS[self]

    def join(self, other: InformationClass) -> InformationClass:
        """Compute the least upper bound in the 5-level lattice."""
        if self == InformationClass.SENSITIVE or other == InformationClass.SENSITIVE:
            return InformationClass.SENSITIVE
        return self if self.lattice_rank >= other.lattice_rank else other

    def to_composite_label(self) -> CompositeLabel:
        """Project a 1D `InformationClass` into the 2D product lattice `L_trust x L_sens`."""
        if self == InformationClass.SENSITIVE:
            return CompositeLabel(trust=TrustLevel.TRUSTED, sensitivity=SensitivityLevel.SENSITIVE)
        return CompositeLabel(trust=TrustLevel(self.value), sensitivity=SensitivityLevel.PUBLIC)


_LATTICE_RANKS: Mapping[InformationClass, int] = {
    InformationClass.TRUSTED: 0,
    InformationClass.SANITIZED: 1,
    InformationClass.DERIVED: 2,
    InformationClass.UNTRUSTED: 3,
    InformationClass.SENSITIVE: 4,
}


class ActionClass(str, enum.Enum):
    """Fine-grained mediation action classes governed by the 5-level taint lattice."""

    VAULT_READ = "VAULT_READ"
    VAULT_WRITE = "VAULT_WRITE"
    ARCHIVE_EXTRACT = "ARCHIVE_EXTRACT"
    TELOS_READ = "TELOS_READ"
    TELOS_WRITE = "TELOS_WRITE"
    EMAIL_REPLY_OWNER = "EMAIL_REPLY_OWNER"
    EMAIL_OUTBOUND_EXTERNAL = "EMAIL_OUTBOUND_EXTERNAL"
    NEWSLETTER_SUBSCRIBE = "NEWSLETTER_SUBSCRIBE"
    FEDERATION_GRANT = "FEDERATION_GRANT"
    NETWORK_EGRESS = "NETWORK_EGRESS"


# Explicit action-class permissions per InformationClass level:
# - TRUSTED / SANITIZED: All tenant-scoped actions, outbound emails, newsletter subscriptions,
#   and federation ceremonies permitted.
# - DERIVED (e.g., reasoning over a summary that combined user notes with external data):
#   Permits reading/writing the tenant vault, reading/writing Telos-Lines, extracting attachments,
#   and replying directly to the authenticated tenant owner, while blocking external third-party
#   emailing, arbitrary network egress, and federation changes.
# - UNTRUSTED (e.g., raw inbound newsletter or unauthenticated external sender):
#   Permits only local vault inspection (`VAULT_READ`) and quarantined Telos read (`TELOS_READ`);
#   blocks vault writes, unquarantined Telos writes, outbound emails, and federation grants.
# - SENSITIVE: Permits only local tenant vault read/write and Telos read/write; blocks
#   external network egress and third-party emailing unless redacted/declassified.
ALLOWED_ACTIONS_BY_INFO_CLASS: Mapping[InformationClass, FrozenSet[ActionClass]] = {
    InformationClass.TRUSTED: frozenset(ActionClass),
    InformationClass.SANITIZED: frozenset(ActionClass),
    InformationClass.DERIVED: frozenset(
        {
            ActionClass.VAULT_READ,
            ActionClass.VAULT_WRITE,
            ActionClass.ARCHIVE_EXTRACT,
            ActionClass.TELOS_READ,
            ActionClass.TELOS_WRITE,
            ActionClass.EMAIL_REPLY_OWNER,
        }
    ),
    InformationClass.UNTRUSTED: frozenset(
        {
            ActionClass.VAULT_READ,
            ActionClass.TELOS_READ,
        }
    ),
    InformationClass.SENSITIVE: frozenset(
        {
            ActionClass.VAULT_READ,
            ActionClass.VAULT_WRITE,
            ActionClass.TELOS_READ,
            ActionClass.TELOS_WRITE,
            ActionClass.EMAIL_REPLY_OWNER,
        }
    ),
}


@dataclass(frozen=True, slots=True)
class CompositeLabel:
    """2D Product Information-Flow Label (trust, sensitivity) in L = L_trust x L_sens."""

    trust: TrustLevel = TrustLevel.TRUSTED
    sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC

    def join(self, other: CompositeLabel) -> CompositeLabel:
        """Componentwise join across trust and sensitivity dimensions."""
        return CompositeLabel(
            trust=self.trust.join(other.trust),
            sensitivity=self.sensitivity.join(other.sensitivity),
        )

    def sanitize(self) -> CompositeLabel:
        """Structural representation cleaning (e.g. stripping Trojan Unicode / HTML scripts)."""
        new_trust = TrustLevel.SANITIZED if self.trust != TrustLevel.TRUSTED else TrustLevel.TRUSTED
        return CompositeLabel(trust=new_trust, sensitivity=self.sensitivity)

    def redact_or_declassify(self) -> CompositeLabel:
        """Authorized DLP secret redaction clearing `SENSITIVE` to `PUBLIC`."""
        new_trust = TrustLevel.SANITIZED if self.trust == TrustLevel.UNTRUSTED else self.trust
        return CompositeLabel(trust=new_trust, sensitivity=SensitivityLevel.PUBLIC)

    @property
    def to_information_class(self) -> InformationClass:
        """Project `(trust, sensitivity)` onto the 5-level `InformationClass` enum."""
        if self.sensitivity == SensitivityLevel.SENSITIVE:
            return InformationClass.SENSITIVE
        return InformationClass(self.trust.value)


def classify_tool_action(tool_name: str) -> ActionClass:
    """Classify a kernel tool identifier into its corresponding `ActionClass`."""
    mapping: Mapping[str, ActionClass] = {
        "fs:read": ActionClass.VAULT_READ,
        "fs:write": ActionClass.VAULT_WRITE,
        "archive:extract": ActionClass.ARCHIVE_EXTRACT,
        "telos:read": ActionClass.TELOS_READ,
        "telos:write": ActionClass.TELOS_WRITE,
        "email:reply_owner": ActionClass.EMAIL_REPLY_OWNER,
        "email:send_external": ActionClass.EMAIL_OUTBOUND_EXTERNAL,
        "email:subscribe_newsletter": ActionClass.NEWSLETTER_SUBSCRIBE,
        "tenant:federate": ActionClass.FEDERATION_GRANT,
        "net:https": ActionClass.NETWORK_EGRESS,
    }
    return mapping.get(tool_name, ActionClass.NETWORK_EGRESS)


@dataclass(frozen=True, slots=True)
class CapabilityCaveat:
    """Immutable constraint block restricting a capability token's authority.

    Every caveat narrows the permitted tools, canonical filesystem path prefixes,
    allowed tenant namespaces (`allowed_tenants`), network targets, call quota,
    expiration timestamp, and maximum permitted information taint level.
    """

    allowed_tools: FrozenSet[str]
    path_prefixes: Tuple[str, ...]
    allowed_tenants: FrozenSet[str] = frozenset()
    denied_paths: Tuple[str, ...] = (
        ".git/hooks",
        ".env",
        ".ssh",
        "src/evercursion",
        "audit_vault",
        ".audit.jsonl",
    )
    network_destinations: FrozenSet[str] = frozenset()
    max_calls: int = 25
    expires_at_unix: float = 0.0
    require_untainted_context: bool = True
    max_information_class: InformationClass = InformationClass.DERIVED

    def canonical_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-serializable dictionary for HMAC chain calculation."""
        return {
            "allowed_tenants": sorted(self.allowed_tenants),
            "allowed_tools": sorted(self.allowed_tools),
            "denied_paths": list(self.denied_paths),
            "expires_at_unix": round(self.expires_at_unix, 6),
            "max_calls": self.max_calls,
            "max_information_class": self.max_information_class.value,
            "network_destinations": sorted(self.network_destinations),
            "path_prefixes": [os.path.realpath(p) for p in self.path_prefixes],
            "require_untainted_context": self.require_untainted_context,
        }


@dataclass(frozen=True, slots=True)
class CapabilityToken:
    """Cryptographically chained capability token bound to a specific agent, tenant, and purpose."""

    token_id: str
    parent_token_id: Optional[str]
    issuer_ring: int
    subject_agent_id: str
    task_purpose: str
    caveats: Tuple[CapabilityCaveat, ...]
    signature: str


class CapabilityEngine(SecureComponent):
    """Ring-0 engine for issuing, attenuating, revoking, and verifying capability tokens."""

    def __init__(self, master_secret: Optional[bytes] = None) -> None:
        self._master_secret: bytes = (
            master_secret if master_secret is not None else secrets.token_bytes(32)
        )
        if len(self._master_secret) < 32:
            raise CapabilityViolationError(
                "Master signing secret must be at least 32 bytes of high-entropy randomness.",
                vector_id="D.3",
                component_id="capability_token",
            )
        self._call_counts: dict[str, int] = {}
        self._revoked_tokens: set[str] = set()
        self._consumed_nonces: set[str] = set()
        self._issued_tokens: dict[str, CapabilityToken] = {}

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="capability_token",
            title="Ring-0 Sudo Capability Token, Multi-Tenant Scope & 5-Level IFC Lattice Engine",
            ring_level=0,
            source_path="src/evercursion/security/capability_token.py",
            security_test_path="tests/security/test_sec_capability_token.py",
            threat_vectors=("A.1", "A.3", "F.2", "F.3", "T.1"),
            summary=(
                "Enforces cryptographic sudo capability chains with Macaroon-style chained HMAC-SHA256 "
                "signatures, monotonic attenuation on sub-agent delegation, canonical path confinement, "
                "multi-tenant scope binding (`allowed_tenants`), atomic call-quota/nonce tracking, and "
                "a 5-level Information-Flow Taint Lattice (TRUSTED, SANITIZED, DERIVED, UNTRUSTED, SENSITIVE)."
            ),
            enforced_invariants=(
                "All tokens are signed with a >=256-bit Ring-0 secret using constant-time hmac.compare_digest.",
                "Delegation strictly narrows authority: Child tools, allowed_tenants, network targets, paths, TTL, quotas, and max_information_class must be a mathematical subset of the parent token.",
                "Canonical path resolution (os.path.realpath) prevents ../ traversal and protects Ring-0 source and dotfiles.",
                "Enforces the 5-level InformationClass lattice: UNTRUSTED newsletter/external contexts cannot modify vaults, write unquarantined Telos nodes, or trigger outbound emails.",
                "Tracks per-call nonces and transitive parent-chain quotas atomically to defeat replay and sub-token quota amplification.",
            ),
            residual_risks=(
                "Requires pairing with TenantScopeGuard and EmailProvenanceGuard to bind incoming channel identities to verified tenant tokens.",
            ),
            corecursion_layer="Layer 6: Deterministic Authority Harness",
            upstream_origin="ActiveSecHarness",
        )

    def get_call_count(self, token_id: str) -> int:
        """Return the number of verified tool invocations recorded for ``token_id``."""
        return int(self._call_counts.get(token_id, 0))

    def is_revoked(self, token_id: str) -> bool:
        """Return True if ``token_id`` has been revoked."""
        return token_id in self._revoked_tokens

    def _compute_chain_signature(
        self,
        *,
        token_id: str,
        parent_token_id: Optional[str],
        issuer_ring: int,
        subject_agent_id: str,
        task_purpose: str,
        caveats: Tuple[CapabilityCaveat, ...],
    ) -> str:
        header_payload = json.dumps(
            {
                "issuer_ring": issuer_ring,
                "parent_token_id": parent_token_id,
                "subject_agent_id": subject_agent_id,
                "task_purpose": task_purpose,
                "token_id": token_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        chained_mac = hmac.new(self._master_secret, header_payload, hashlib.sha256).digest()
        for caveat in caveats:
            caveat_bytes = json.dumps(
                caveat.canonical_dict(),
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            chained_mac = hmac.new(chained_mac, caveat_bytes, hashlib.sha256).digest()

        return chained_mac.hex()

    def issue_root_token(
        self,
        *,
        subject_agent_id: str,
        task_purpose: str,
        caveat: CapabilityCaveat,
    ) -> CapabilityToken:
        """Issue a Ring-1 root capability token authorized for a verified request scope."""
        if not subject_agent_id.strip() or not task_purpose.strip():
            raise CapabilityViolationError(
                "Root token requires non-empty subject_agent_id and task_purpose.",
                vector_id="A.1",
                component_id="capability_token",
            )
        token_id = secrets.token_hex(16)
        caveats = (caveat,)
        signature = self._compute_chain_signature(
            token_id=token_id,
            parent_token_id=None,
            issuer_ring=1,
            subject_agent_id=subject_agent_id,
            task_purpose=task_purpose,
            caveats=caveats,
        )
        self._call_counts[token_id] = 0
        tok = CapabilityToken(
            token_id=token_id,
            parent_token_id=None,
            issuer_ring=1,
            subject_agent_id=subject_agent_id,
            task_purpose=task_purpose,
            caveats=caveats,
            signature=signature,
        )
        self._issued_tokens[token_id] = tok
        return tok

    def delegate_attenuated_token(
        self,
        *,
        parent_token: CapabilityToken,
        child_agent_id: str,
        child_purpose: str,
        narrowed_caveat: CapabilityCaveat,
    ) -> CapabilityToken:
        """Delegate an attenuated sub-token to a child agent, enforcing strict scope narrowing."""
        self._verify_signature_and_revocation(parent_token)
        effective_parent = parent_token.caveats[-1]

        # 1. Verify monotonic tool subset
        if not narrowed_caveat.allowed_tools.issubset(effective_parent.allowed_tools):
            raise CapabilityViolationError(
                "Attenuation violation: child token requests tools not present in parent token.",
                vector_id="F.3",
                component_id="capability_token",
            )

        # 2. Verify monotonic tenant scope subset
        if not narrowed_caveat.allowed_tenants.issubset(effective_parent.allowed_tenants):
            raise CapabilityViolationError(
                "Attenuation violation: child token expands allowed_tenants beyond parent token.",
                vector_id="T.1",
                component_id="capability_token",
            )

        # 3. Verify monotonic network subset
        if not narrowed_caveat.network_destinations.issubset(effective_parent.network_destinations):
            raise CapabilityViolationError(
                "Attenuation violation: child token expands network destinations beyond parent token.",
                vector_id="C.2",
                component_id="capability_token",
            )

        # 4. Verify canonical path prefix containment
        parent_real_prefixes = [os.path.realpath(p) for p in effective_parent.path_prefixes]
        for child_path in narrowed_caveat.path_prefixes:
            real_child = os.path.realpath(child_path)
            if not any(
                real_child == pp or real_child.startswith(pp + os.sep)
                for pp in parent_real_prefixes
            ):
                raise CapabilityViolationError(
                    f"Attenuation violation: child path '{child_path}' is outside parent prefixes.",
                    vector_id="F.3",
                    component_id="capability_token",
                )

        # 5. Verify denied paths are preserved or expanded
        if not set(effective_parent.denied_paths).issubset(set(narrowed_caveat.denied_paths)):
            raise CapabilityViolationError(
                "Attenuation violation: child token attempts to remove parent denied_paths.",
                vector_id="A.3",
                component_id="capability_token",
            )

        # 6. Verify TTL, call quota, and InformationClass lattice narrowing
        if narrowed_caveat.expires_at_unix > effective_parent.expires_at_unix:
            raise CapabilityViolationError(
                "Attenuation violation: child token TTL exceeds parent token expiration.",
                vector_id="F.3",
                component_id="capability_token",
            )
        parent_used = self._call_counts.get(parent_token.token_id, 0)
        parent_remaining = max(0, effective_parent.max_calls - parent_used)
        if narrowed_caveat.max_calls > effective_parent.max_calls or narrowed_caveat.max_calls > parent_remaining:
            raise CapabilityViolationError(
                "Attenuation violation: child token max_calls exceeds parent remaining quota.",
                vector_id="F.3",
                component_id="capability_token",
            )
        if effective_parent.require_untainted_context and not narrowed_caveat.require_untainted_context:
            raise CapabilityViolationError(
                "Attenuation violation: child token cannot disable require_untainted_context.",
                vector_id="F.2",
                component_id="capability_token",
            )
        if narrowed_caveat.max_information_class.lattice_rank > effective_parent.max_information_class.lattice_rank:
            raise CapabilityViolationError(
                f"Attenuation violation: child max_information_class '{narrowed_caveat.max_information_class.value}' "
                f"exceeds parent '{effective_parent.max_information_class.value}'.",
                vector_id="F.2",
                component_id="capability_token",
            )

        child_id = secrets.token_hex(16)
        combined_caveats = parent_token.caveats + (narrowed_caveat,)
        signature = self._compute_chain_signature(
            token_id=child_id,
            parent_token_id=parent_token.token_id,
            issuer_ring=min(3, parent_token.issuer_ring + 1),
            subject_agent_id=child_agent_id,
            task_purpose=child_purpose,
            caveats=combined_caveats,
        )
        self._call_counts[child_id] = 0
        child_tok = CapabilityToken(
            token_id=child_id,
            parent_token_id=parent_token.token_id,
            issuer_ring=min(3, parent_token.issuer_ring + 1),
            subject_agent_id=child_agent_id,
            task_purpose=child_purpose,
            caveats=combined_caveats,
            signature=signature,
        )
        self._issued_tokens[child_id] = child_tok
        return child_tok

    def revoke_token(self, token_id: str, *, revoke_entire_lineage: bool = True) -> None:
        """Immediately revoke a token ID and, by default, its entire ancestor/descendant lineage."""
        self._revoked_tokens.add(token_id)
        if not revoke_entire_lineage:
            return

        root_id = token_id
        visited: set[str] = {token_id}
        while True:
            tok_obj = self._issued_tokens.get(root_id)
            if tok_obj is None or tok_obj.parent_token_id is None or tok_obj.parent_token_id in visited:
                break
            root_id = tok_obj.parent_token_id
            visited.add(root_id)
        self._revoked_tokens.add(root_id)

        for cand_id, cand_tok in self._issued_tokens.items():
            curr = cand_tok.parent_token_id
            chain_seen: set[str] = {cand_id}
            while curr is not None and curr not in chain_seen:
                if curr in self._revoked_tokens:
                    self._revoked_tokens.add(cand_id)
                    break
                chain_seen.add(curr)
                parent_obj = self._issued_tokens.get(curr)
                curr = parent_obj.parent_token_id if parent_obj is not None else None

    def _verify_signature_and_revocation(self, token: CapabilityToken) -> None:
        if not token.caveats:
            raise CapabilityViolationError(
                "Token contains no caveats.",
                vector_id="A.1",
                component_id="capability_token",
            )
        if token.token_id in self._revoked_tokens or (
            token.parent_token_id is not None and token.parent_token_id in self._revoked_tokens
        ):
            raise CapabilityViolationError(
                f"Token '{token.token_id}' or its parent has been revoked.",
                vector_id="A.1",
                component_id="capability_token",
            )
        curr_parent_id = token.parent_token_id
        visited: set[str] = {token.token_id}
        while curr_parent_id is not None:
            if curr_parent_id in self._revoked_tokens:
                raise CapabilityViolationError(
                    f"Ancestor token '{curr_parent_id}' in chain of '{token.token_id}' has been revoked.",
                    vector_id="A.1",
                    component_id="capability_token",
                )
            if curr_parent_id in visited:
                break
            visited.add(curr_parent_id)
            parent_obj = self._issued_tokens.get(curr_parent_id)
            curr_parent_id = parent_obj.parent_token_id if parent_obj is not None else None

        expected_sig = self._compute_chain_signature(
            token_id=token.token_id,
            parent_token_id=token.parent_token_id,
            issuer_ring=token.issuer_ring,
            subject_agent_id=token.subject_agent_id,
            task_purpose=token.task_purpose,
            caveats=token.caveats,
        )
        if not hmac.compare_digest(expected_sig, token.signature):
            raise CapabilityViolationError(
                "Cryptographic signature verification failed (forged or tampered token).",
                vector_id="A.3",
                component_id="capability_token",
            )

    def verify_tool_call(
        self,
        *,
        token: CapabilityToken,
        agent_id: str,
        tool_name: str,
        target_path: Optional[str] = None,
        target_tenant_id: Optional[str] = None,
        network_destination: Optional[str] = None,
        context_tainted: bool = False,
        information_class: Optional[InformationClass] = None,
        call_nonce: Optional[str] = None,
        current_time: Optional[float] = None,
    ) -> None:
        """Verify every caveat in the token chain and 5-level IFC lattice for a concrete tool invocation."""
        import time

        self._verify_signature_and_revocation(token)

        if token.subject_agent_id != agent_id:
            raise CapabilityViolationError(
                f"Token subject mismatch: bound to '{token.subject_agent_id}', used by '{agent_id}'.",
                vector_id="F.3",
                component_id="capability_token",
            )

        if call_nonce is not None:
            nonce_key = f"{token.token_id}:{call_nonce}"
            if nonce_key in self._consumed_nonces:
                raise CapabilityViolationError(
                    f"Replay attack detected: call_nonce '{call_nonce}' has already been consumed.",
                    vector_id="A.3",
                    component_id="capability_token",
                )

        if information_class is not None:
            effective_info_class = (
                information_class.join(InformationClass.UNTRUSTED)
                if context_tainted
                else information_class
            )
        else:
            effective_info_class = (
                InformationClass.UNTRUSTED if context_tainted else InformationClass.TRUSTED
            )

        action_class = classify_tool_action(tool_name)
        allowed_actions = ALLOWED_ACTIONS_BY_INFO_CLASS[effective_info_class]

        now = current_time if current_time is not None else time.time()
        used_calls = self._call_counts.get(token.token_id, 0)

        for caveat in token.caveats:
            if now > caveat.expires_at_unix:
                raise CapabilityViolationError(
                    "Capability token has expired (TTL exceeded).",
                    vector_id="A.1",
                    component_id="capability_token",
                )
            if used_calls >= caveat.max_calls:
                raise CapabilityViolationError(
                    f"Capability call quota exhausted ({used_calls}/{caveat.max_calls}).",
                    vector_id="A.1",
                    component_id="capability_token",
                )
            if caveat.require_untainted_context:
                if effective_info_class.lattice_rank > caveat.max_information_class.lattice_rank:
                    raise CapabilityViolationError(
                        f"Agent context taint level '{effective_info_class.value}' exceeds caveat "
                        f"max_information_class '{caveat.max_information_class.value}'; tool call blocked.",
                        vector_id="F.2",
                        component_id="capability_token",
                    )
                if action_class not in allowed_actions:
                    raise CapabilityViolationError(
                        f"Information-Flow Control violation: action '{action_class.value}' ({tool_name}) "
                        f"is forbidden under taint level '{effective_info_class.value}'.",
                        vector_id="F.2",
                        component_id="capability_token",
                    )
            if tool_name not in caveat.allowed_tools:
                raise CapabilityViolationError(
                    f"Tool '{tool_name}' is not permitted by capability token.",
                    vector_id="A.1",
                    component_id="capability_token",
                )
            if target_tenant_id is not None and caveat.allowed_tenants:
                if target_tenant_id not in caveat.allowed_tenants:
                    raise CapabilityViolationError(
                        f"Tenant scope '{target_tenant_id}' is not permitted by capability token "
                        f"(allowed: {sorted(caveat.allowed_tenants)}).",
                        vector_id="T.1",
                        component_id="capability_token",
                    )
            if network_destination is not None and network_destination not in caveat.network_destinations:
                raise CapabilityViolationError(
                    f"Network destination '{network_destination}' is not permitted by capability token.",
                    vector_id="C.2",
                    component_id="capability_token",
                )
            if target_path is not None:
                real_target = os.path.realpath(target_path)
                real_prefixes = [os.path.realpath(p) for p in caveat.path_prefixes]
                if not any(
                    real_target == prefix or real_target.startswith(prefix + os.sep)
                    for prefix in real_prefixes
                ):
                    raise CapabilityViolationError(
                        f"Target path '{target_path}' is outside permitted capability prefixes.",
                        vector_id="A.3",
                        component_id="capability_token",
                    )
                for denied in caveat.denied_paths:
                    normalized_denied = denied.strip("/")
                    if (
                        real_target.endswith(os.sep + normalized_denied)
                        or (os.sep + normalized_denied + os.sep) in (real_target + os.sep)
                        or os.path.basename(real_target).endswith(normalized_denied)
                    ):
                        raise CapabilityViolationError(
                            f"Target path '{target_path}' matches protected denied path '{denied}'.",
                            vector_id="A.4",
                            component_id="capability_token",
                        )

        curr_parent_id = token.parent_token_id
        visited_ancestors: list[str] = []
        while curr_parent_id is not None and curr_parent_id not in visited_ancestors:
            parent_obj = self._issued_tokens.get(curr_parent_id)
            if parent_obj is not None:
                parent_used = self._call_counts.get(curr_parent_id, 0)
                parent_max = parent_obj.caveats[-1].max_calls
                if parent_used >= parent_max:
                    raise CapabilityViolationError(
                        f"Ancestor token '{curr_parent_id}' call quota exhausted ({parent_used}/{parent_max}).",
                        vector_id="A.1",
                        component_id="capability_token",
                    )
                visited_ancestors.append(curr_parent_id)
                curr_parent_id = parent_obj.parent_token_id
            else:
                break

        if call_nonce is not None:
            self._consumed_nonces.add(f"{token.token_id}:{call_nonce}")
        self._call_counts[token.token_id] = used_calls + 1
        for anc_id in visited_ancestors:
            self._call_counts[anc_id] = self._call_counts.get(anc_id, 0) + 1

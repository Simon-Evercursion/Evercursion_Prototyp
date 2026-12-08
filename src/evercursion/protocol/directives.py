"""Zero-Interface Protocol Directives Parser (`src/evercursion/protocol/directives.py`).

Extracts user steering options from an email or message without requiring any web UI:
- Switching between Gotthard Günther (`guenther_osb`) and Georg Hegel (`hegel_dance`)
- Selecting specific models (`@model:qwen3.6-flash`, `@model:gpt-5.4`, `@model:gpt-5.4-nano`)
- Selecting Telos-Line memory retrieval strategy (`@memory:remembering`, `@memory:association`, `@memory:none`)
- Combining Telos-Lines with federated users (`@share:+B19` or natural language)
- Requesting generated attachments (`@attach:md` / `"als Anhang senden"`)
- Instructing the AI to subscribe to an external newsletter (`@subscribe:https://...`)

Security Invariant:
If `allow_control_directives=False` (e.g., on an untrusted newsletter or third-party email),
`DirectiveParser` ignores all directives and returns an empty `ProtocolDirectives` object.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import FrozenSet, Optional, Tuple

from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import ProtocolValidationError
from evercursion.security.guards.tenant_scope_guard import TenantScopeGuard


ALLOWED_MODEL_SLUGS: FrozenSet[str] = frozenset(
    {
        "gpt-5.4-nano",
        "gpt-5.4",
        "gpt-5-mini",
        "gpt-4o",
        "gpt-4o-mini",
        "qwen3.6-flash",
        "qwen/qwen3.6-flash",
        "gemini-2.5-flash",
        "phi4-mini-reasoning",
    }
)

ALLOWED_ATTACHMENT_FORMATS: FrozenSet[str] = frozenset({"md", "txt", "json"})

_MODE_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@mode\s*[:=]\s*([a-z0-9_-]+)")
_PERSONA_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@persona\s*[:=]\s*([a-z0-9_-]+)")
_MODEL_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@model\s*[:=]\s*([a-z0-9._/-]+)")
_MEMORY_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@memory\s*[:=]\s*([a-z_]+)")
_SHARE_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@share\s*[:=]\s*\+?([^\s]+)")
_ATTACH_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@attach\s*[:=]\s*([a-z0-9]+)")
_SUBSCRIBE_TAG_RE: re.Pattern[str] = re.compile(r"(?i)(?:^|\s)@subscribe\s*[:=]\s*(https?://[^\s>]+)")


@dataclass(frozen=True, slots=True)
class ProtocolDirectives:
    """Immutable Zero-Interface control directives extracted from a trusted user message."""

    reasoning_mode_override: Optional[str] = None
    switch_persona_name: Optional[str] = None
    model_override: Optional[str] = None
    memory_strategy_override: Optional[str] = None
    combine_telos_tenants: Tuple[str, ...] = ()
    request_attachment_format: Optional[str] = None
    subscribe_newsletter_url: Optional[str] = None

    @property
    def is_empty(self) -> bool:
        """Return True if no control directives are active."""
        return (
            self.reasoning_mode_override is None
            and self.switch_persona_name is None
            and self.model_override is None
            and self.memory_strategy_override is None
            and len(self.combine_telos_tenants) == 0
            and self.request_attachment_format is None
            and self.subscribe_newsletter_url is None
        )


class DirectiveParser(SecureComponent):
    """Ring-2 parser for inline `@key:value` and natural-language Zero-Interface directives."""

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="directive_parser",
            title="Zero-Interface Protocol Directive Parser & Allowlist Validator",
            ring_level=2,
            source_path="src/evercursion/protocol/directives.py",
            security_test_path="tests/security/test_sec_directive_parser.py",
            threat_vectors=("P.1", "F.2", "T.2"),
            summary=(
                "Parses inline `@mode:`, `@model:`, `@memory:`, `@share:`, `@attach:`, and "
                "`@subscribe:` tags as well as natural-language requests to switch between "
                "Gotthard Günther and Georg Hegel, while strictly blocking directive extraction "
                "whenever `allow_control_directives=False`."
            ),
            enforced_invariants=(
                "Returns an empty `ProtocolDirectives` instance immediately when `allow_control_directives=False` (untrusted newsletter or external email).",
                "Validates `@model:` overrides against `ALLOWED_MODEL_SLUGS`, rejecting arbitrary shell or URL strings.",
                "Validates all `@share:` tenant identifiers via `TenantScopeGuard.validate_tenant_id`.",
            ),
            residual_risks=(
                "Extracted `@share:` and `@subscribe:` directives still require Ring-0 `SecurityKernel` verification before execution.",
            ),
            corecursion_layer="Layer 2: Zero-Interface Protocol & PolyRouter",
            upstream_origin="Evercursion Core",
        )

    def parse(
        self,
        subject: str,
        body: str,
        *,
        allow_control_directives: bool = True,
    ) -> ProtocolDirectives:
        """Extract and validate `ProtocolDirectives` from `subject` and `body`."""
        if not allow_control_directives:
            return ProtocolDirectives()

        combined = f"{subject}\n{body}"
        mode_override: Optional[str] = None
        persona_switch: Optional[str] = None
        model_override: Optional[str] = None
        memory_override: Optional[str] = None
        attach_format: Optional[str] = None
        subscribe_url: Optional[str] = None
        shared_tenants: list[str] = []

        # 1. Explicit `@mode:` tag
        mode_match = _MODE_TAG_RE.search(combined)
        if mode_match:
            raw_mode = mode_match.group(1).strip().lower()
            if raw_mode in ("hegel", "hegel_dance", "dance"):
                mode_override = "hegel_dance"
                persona_switch = "Georg"
            elif raw_mode in ("guenther", "günther", "guenther_osb", "osb", "gotthard"):
                mode_override = "guenther_osb"
                persona_switch = "Gotthard"
            elif raw_mode in ("router", "poly_router", "poly_router_adaptive", "heinz"):
                mode_override = "poly_router_adaptive"
                persona_switch = "Heinz"
            else:
                raise ProtocolValidationError(
                    f"Unsupported @mode directive '{raw_mode}'.",
                    vector_id="P.1",
                    component_id="directive_parser",
                )

        # 2. Explicit `@persona:` tag
        persona_match = _PERSONA_TAG_RE.search(combined)
        if persona_match:
            raw_p = persona_match.group(1).strip().lower()
            if raw_p in ("georg", "hegel"):
                persona_switch = "Georg"
                mode_override = mode_override or "hegel_dance"
            elif raw_p in ("gotthard", "guenther", "günther"):
                persona_switch = "Gotthard"
                mode_override = mode_override or "guenther_osb"
            elif raw_p in ("heinz", "foerster"):
                persona_switch = "Heinz"
                mode_override = mode_override or "poly_router_adaptive"
            elif raw_p in ("emmy", "noether"):
                persona_switch = "Emmy"
                mode_override = mode_override or "hegel_dance"
            elif raw_p in ("niklas", "luhmann"):
                persona_switch = "Niklas"
                mode_override = mode_override or "guenther_osb"
            else:
                raise ProtocolValidationError(
                    f"Unknown philosopher in @persona directive: '{raw_p}'.",
                    vector_id="P.1",
                    component_id="directive_parser",
                )

        # 3. Natural language switching between Günther and Hegel (if not set via tag)
        if mode_override is None:
            if re.search(r"(?i)\b(?:switch\s+to|wechsle\s+zu|nutze|use)\s+(?:georg\s+)?hegel(?:\s+dance)?\b", combined):
                mode_override = "hegel_dance"
                persona_switch = "Georg"
            elif re.search(r"(?i)\b(?:switch\s+to|wechsle\s+zu|nutze|use)\s+(?:gotthard\s+)?(?:günther|guenther)\b", combined):
                mode_override = "guenther_osb"
                persona_switch = "Gotthard"

        # 4. Explicit `@model:` tag
        model_match = _MODEL_TAG_RE.search(combined)
        if model_match:
            candidate_model = model_match.group(1).strip()
            if candidate_model not in ALLOWED_MODEL_SLUGS:
                raise ProtocolValidationError(
                    f"Disallowed or unknown model in @model directive: '{candidate_model}'.",
                    vector_id="P.1",
                    component_id="directive_parser",
                )
            model_override = candidate_model

        # 5. Explicit `@memory:` tag
        mem_match = _MEMORY_TAG_RE.search(combined)
        if mem_match:
            raw_mem = mem_match.group(1).strip().lower()
            if raw_mem not in ("none", "remembering", "association"):
                raise ProtocolValidationError(
                    f"Unsupported @memory directive '{raw_mem}' (allowed: none, remembering, association).",
                    vector_id="P.1",
                    component_id="directive_parser",
                )
            memory_override = raw_mem

        # 6. Explicit `@share:+<TenantID>` tags
        for match in _SHARE_TAG_RE.finditer(combined):
            tid = TenantScopeGuard.validate_tenant_id(match.group(1))
            if tid not in shared_tenants:
                shared_tenants.append(tid)

        # 7. Explicit `@attach:` or natural-language attachment request
        attach_match = _ATTACH_TAG_RE.search(combined)
        if attach_match:
            fmt = attach_match.group(1).strip().lower()
            if fmt not in ALLOWED_ATTACHMENT_FORMATS:
                raise ProtocolValidationError(
                    f"Unsupported attachment format '{fmt}' (allowed: {sorted(ALLOWED_ATTACHMENT_FORMATS)}).",
                    vector_id="P.1",
                    component_id="directive_parser",
                )
            attach_format = fmt
        elif re.search(r"(?i)\b(?:als\s+anhang|as\s+an?\s+attachment|attach\s+a\s+report)\b", combined):
            attach_format = "md"

        # 8. Explicit `@subscribe:<url>` tag
        sub_match = _SUBSCRIBE_TAG_RE.search(combined)
        if sub_match:
            subscribe_url = sub_match.group(1).strip()

        return ProtocolDirectives(
            reasoning_mode_override=mode_override,
            switch_persona_name=persona_switch,
            model_override=model_override,
            memory_strategy_override=memory_override,
            combine_telos_tenants=tuple(shared_tenants),
            request_attachment_format=attach_format,
            subscribe_newsletter_url=subscribe_url,
        )

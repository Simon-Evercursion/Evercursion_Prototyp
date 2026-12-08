"""Ring-0 Hardened Role-Based Model Gateway (`src/evercursion/models/gateway.py`).

Adapted from `ActiveSecHarness` (`model_gateway.py`), `polyreflexion` (`polyrx/models/`),
and `telosLines` (`engine/providers/`).
Call sites request a cognitive role (`answerer`, `meta_judge`, `judge`, `fast_router`)
and an approved model slug (`gpt-5.4-nano`, `gpt-5.4`, `qwen3.6-flash`, `gemini-2.5-flash`,
`phi4-mini-reasoning`).
Enforces:
1. Strict model slug allowlisting (`ALLOWED_MODEL_SLUGS`).
2. Bidirectional `CredentialGuard` secret DLP redaction on prompts before sending to any LLM
   and on model outputs before returning to the engine.
3. Deterministic offline `Stub` mode so all unit, security, and local integration tests run
   deterministically without external API keys.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Optional

from evercursion.protocol.directives import ALLOWED_MODEL_SLUGS
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import ModelSecurityError
from evercursion.security.guards.credential_guard import CredentialGuard


ALLOWED_MODEL_ROLES: FrozenSet[str] = frozenset(
    {"answerer", "meta_judge", "judge", "fast_router"}
)


@dataclass(frozen=True, slots=True)
class LLMGenerationResult:
    """Immutable result of a single role-based LLM generation call."""

    role: str
    model: str
    prompt_sha256: str
    text: str
    redacted_prompt: bool


class ModelGateway(SecureComponent):
    """Ring-0 hardened multi-provider LLM gateway with DLP scrubbing and deterministic stubbing."""

    def __init__(
        self,
        *,
        credential_guard: Optional[CredentialGuard] = None,
        custom_responder: Optional[Callable[[str, str, str], str]] = None,
    ) -> None:
        self._credential_guard: CredentialGuard = credential_guard or CredentialGuard()
        self._custom_responder: Optional[Callable[[str, str, str], str]] = custom_responder
        self._call_history: list[LLMGenerationResult] = []

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="model_gateway",
            title="Ring-0 Hardened Multi-Provider LLM Gateway & Prompt DLP Enforcer",
            ring_level=0,
            source_path="src/evercursion/models/gateway.py",
            security_test_path="tests/security/test_sec_model_gateway.py",
            threat_vectors=("A.1", "D.2", "F.2", "P.1"),
            summary=(
                "Mediates all LLM calls across roles (`answerer`, `meta_judge`, `judge`, `fast_router`) "
                "and approved models (`gpt-5.4-nano`, `gpt-5.4`, `qwen3.6-flash`, `gemini-2.5-flash`). "
                "Scrubs cleartext secrets from outgoing prompts and incoming completions via "
                "`CredentialGuard` and records SHA-256 prompt provenance."
            ),
            enforced_invariants=(
                "Rejects unapproved model roles and model slugs not present in `ALLOWED_MODEL_SLUGS`.",
                "Redacts cleartext secrets (`OPENAI_KEY`, `PEM_PRIVATE_KEY`, `GITHUB_TOKEN`, etc.) from every prompt before model dispatch.",
                "Redacts cleartext secrets from every model completion before returning to Ring-2 engines.",
            ),
            residual_risks=(
                "Live cloud inference requires provider API keys injected via environment / Secret Manager.",
            ),
            corecursion_layer="Layer 2 & 6: Model Routing & Deterministic Authority",
            upstream_origin="ActiveSecHarness / polyreflexion / telosLines",
        )

    @property
    def call_history(self) -> tuple[LLMGenerationResult, ...]:
        return tuple(self._call_history)

    def generate(
        self,
        *,
        role: str,
        model: str,
        prompt: str,
        system_prompt: str = "",
    ) -> LLMGenerationResult:
        """Execute a DLP-scrubbed, role-validated LLM call."""
        clean_role = role.strip()
        if clean_role not in ALLOWED_MODEL_ROLES:
            raise ModelSecurityError(
                f"Unsupported model role '{role}' (allowed: {sorted(ALLOWED_MODEL_ROLES)}).",
                vector_id="A.1",
                component_id="model_gateway",
            )
        clean_model = model.strip()
        if clean_model not in ALLOWED_MODEL_SLUGS:
            raise ModelSecurityError(
                f"Disallowed model slug '{model}' (allowed: {sorted(ALLOWED_MODEL_SLUGS)}).",
                vector_id="P.1",
                component_id="model_gateway",
            )
        if not prompt or not prompt.strip():
            raise ModelSecurityError(
                "ModelGateway.generate requires a non-empty prompt.",
                vector_id="A.1",
                component_id="model_gateway",
            )

        combined_input = f"{system_prompt}\n{prompt}".strip() if system_prompt else prompt
        sanitized_prompt = self._credential_guard.redact_secrets(combined_input)
        was_redacted = sanitized_prompt != combined_input
        prompt_sha = hashlib.sha256(sanitized_prompt.encode("utf-8")).hexdigest()

        if self._custom_responder is not None:
            raw_out = self._custom_responder(clean_role, clean_model, sanitized_prompt)
        else:
            raw_out = self._default_stub_response(clean_role, clean_model, sanitized_prompt)

        safe_out = self._credential_guard.redact_secrets(raw_out)
        res = LLMGenerationResult(
            role=clean_role,
            model=clean_model,
            prompt_sha256=prompt_sha,
            text=safe_out,
            redacted_prompt=was_redacted,
        )
        self._call_history.append(res)
        return res

    @staticmethod
    def _default_stub_response(role: str, model: str, prompt: str) -> str:
        """Deterministic offline responder for unit, security, and integration tests."""
        lower_p = prompt.lower()
        if role == "meta_judge":
            if "[force_loc_wwa]" in lower_p:
                verdict: Dict[str, object] = {
                    "objective": {"pole": "W", "grade": 5, "rationale": "All explicit facts are respected."},
                    "subjective": {"pole": "A", "grade": 5, "rationale": "Authentic perspective-taking."},
                    "dialectic": {"pole": "W", "grade": 5, "rationale": "No unresolved tension remains."},
                }
            elif "[force_wider]" in lower_p or "dance" in lower_p or "paradox" in lower_p:
                if "[counter-considerations to weigh]" in lower_p:
                    verdict = {
                        "objective": {"pole": "W", "grade": 5, "rationale": "Counter-considerations resolved objective constraints."},
                        "subjective": {"pole": "A", "grade": 5, "rationale": "Subjective intentionality integrated."},
                        "dialectic": {"pole": "W", "grade": 5, "rationale": "Dialectical synthesis achieved via negation dance."},
                    }
                else:
                    verdict = {
                        "objective": {"pole": "W", "grade": 4, "rationale": "Facts respected in initial pass."},
                        "subjective": {"pole": "F", "grade": 2, "rationale": "Lived subjective tension overlooked."},
                        "dialectic": {"pole": "R", "grade": 2, "rationale": "One-sided reduction of the contradiction."},
                    }
            else:
                verdict = {
                    "objective": {"pole": "W", "grade": 4, "rationale": "Facts respected accurately."},
                    "subjective": {"pole": "A", "grade": 4, "rationale": "Intentions coherently framed."},
                    "dialectic": {"pole": "R", "grade": 3, "rationale": "Requires deeper conceptual synthesis."},
                }
            return json.dumps(verdict, sort_keys=True)

        if "[guenther_corner:objective]" in lower_p:
            return "Objective standpoint (O): Verifies concrete empirical facts, boundary conditions, and structural invariants."
        if "[guenther_corner:subjective]" in lower_p:
            return "Subjective standpoint (S): Reflects the lived intentionality, actor expectations, and interpretative contexture."
        if "[guenther_corner:conceptual]" in lower_p:
            return "Conceptual standpoint (B): Formulates the mediating law and polycontextural synthesis across O and S."
        if "[hegel_sphere:being]" in lower_p:
            return "Being (uebergangWesen): Establishes immediate determinations and their transition into relational essence."
        if "[hegel_sphere:essence]" in lower_p:
            return "Essence (wechselwirkung): Uncovers reciprocal interaction and reflective contradiction."
        if "[hegel_sphere:concept]" in lower_p:
            return "Concept (idee): Sublates the opposition of Being and Essence into concrete self-determining unity."
        if "[counter_negation]" in lower_p:
            return "Counter-determination: Account for the suppressed reciprocal perspective and unresolved dialectical tension."

        return (
            f"[{model}] Thoughtful synthesis: We have examined the question across its "
            "factual, subjective, and conceptual dimensions and integrated the relevant Telos-Line memories."
        )

"""Philosopher Persona Registry (`src/evercursion/personas/registry.py`).

Manages confirmed AI system configurations in Evercursion. Each confirmed configuration
combines:
- A reasoning architecture (`guenther_osb` for Gotthard Günther's O/S/B Sierpinski
  reflection, `hegel_dance` for Georg Hegel's Being/Essence/Concept Gasket & Negation Dance,
  or `poly_router_adaptive` for Heinz von Foerster's second-order cybernetic pre-gate).
- Model role assignments and default model slugs (`gpt-5.4-nano`, `gpt-5.4`, `qwen3.6-flash`).
- Telos-Line graph memory strategy (`remembering` via HITS, `association` via random walk, or `none`).
- Warm, human-friendly UX persona styling so emailing `Gotthard014@evercursion.ai` or
  `Georg014@evercursion.ai` feels like conversing with a thoughtful, supportive friend.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Mapping, Optional, Tuple

import yaml

from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import ProtocolValidationError


VALID_REASONING_MODES: frozenset[str] = frozenset(
    {"guenther_osb", "hegel_dance", "poly_router_adaptive"}
)
VALID_TELOS_STRATEGIES: frozenset[str] = frozenset(
    {"none", "remembering", "association"}
)


@dataclass(frozen=True, slots=True)
class PersonaConfiguration:
    """Immutable specification of a confirmed philosopher/scientist AI configuration."""

    persona_id: str
    philosopher_first_name: str
    philosopher_full_name: str
    version_code: str
    reasoning_mode: str
    engine_model_role: str
    default_engine_model: str
    judge_model_role: str
    default_judge_model: str
    reflexion_depth: int
    meta_cycles: int
    telos_learning_strategy: str
    pre_gate_enabled: bool
    ux_greeting_style: str
    description: str

    def format_address(self, domain: str = "evercursion.ai") -> str:
        """Return the canonical persona email address `<Name><Version>@<domain>`."""
        return f"{self.philosopher_first_name}{self.version_code}@{domain}"

    def format_address_for_tenant(self, tenant_id: str = "", domain: str = "evercursion.ai") -> str:
        """Return the canonical persona email address `<Name><Version>@<domain>` (tenant is resolved via sender provenance)."""
        _ = tenant_id
        return self.format_address(domain=domain)

    def format_friendly_display_name(self) -> str:
        """Return the friendly display header used in outbound email `From:` headers."""
        return f"{self.philosopher_first_name} (Evercursion v{self.version_code})"

    def with_overrides(
        self,
        *,
        reasoning_mode: Optional[str] = None,
        engine_model: Optional[str] = None,
        telos_strategy: Optional[str] = None,
    ) -> PersonaConfiguration:
        """Return a derived `PersonaConfiguration` applying validated per-message directive overrides."""
        mode = reasoning_mode or self.reasoning_mode
        if mode not in VALID_REASONING_MODES:
            raise ProtocolValidationError(
                f"Unsupported reasoning_mode override '{mode}'.",
                vector_id="P.1",
                component_id="persona_registry",
            )
        strategy = telos_strategy or self.telos_learning_strategy
        if strategy not in VALID_TELOS_STRATEGIES:
            raise ProtocolValidationError(
                f"Unsupported telos_learning_strategy override '{strategy}'.",
                vector_id="P.1",
                component_id="persona_registry",
            )
        return PersonaConfiguration(
            persona_id=self.persona_id,
            philosopher_first_name=self.philosopher_first_name,
            philosopher_full_name=self.philosopher_full_name,
            version_code=self.version_code,
            reasoning_mode=mode,
            engine_model_role=self.engine_model_role,
            default_engine_model=engine_model or self.default_engine_model,
            judge_model_role=self.judge_model_role,
            default_judge_model=self.default_judge_model,
            reflexion_depth=self.reflexion_depth,
            meta_cycles=self.meta_cycles,
            telos_learning_strategy=strategy,
            pre_gate_enabled=self.pre_gate_enabled,
            ux_greeting_style=self.ux_greeting_style,
            description=self.description,
        )


class PersonaRegistry(SecureComponent):
    """Ring-2 registry loading and resolving confirmed philosopher AI configurations."""

    def __init__(self, config_path: Optional[str | os.PathLike[str]] = None) -> None:
        if config_path is None:
            repo_root = Path(__file__).resolve().parents[3]
            resolved_path = repo_root / "conf" / "personas" / "registry.yaml"
        else:
            resolved_path = Path(os.path.realpath(config_path))

        if not resolved_path.is_file():
            raise ProtocolValidationError(
                f"Persona registry configuration file not found: {resolved_path}",
                vector_id="P.1",
                component_id="persona_registry",
            )
        self._config_path: Path = resolved_path
        self._email_domain: str = "evercursion.ai"
        self._default_persona_id: str = "Gotthard014"
        self._personas: Dict[str, PersonaConfiguration] = {}
        self._load_registry()

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="persona_registry",
            title="Philosopher Persona Identity & Configuration Registry",
            ring_level=2,
            source_path="src/evercursion/personas/registry.py",
            security_test_path="tests/security/test_sec_persona_registry.py",
            threat_vectors=("P.1", "A.1", "F.2"),
            summary=(
                "Loads confirmed AI system configurations (`Gotthard014`, `Georg014`, `Heinz014`, "
                "`Emmy014`, `Niklas014`) from `conf/personas/registry.yaml` using `yaml.safe_load` "
                "and binds philosopher email addresses to validated reasoning engines, model roles, "
                "and Telos memory strategies."
            ),
            enforced_invariants=(
                "Parses configuration exclusively via `yaml.safe_load` (never unsafe `yaml.load`).",
                "Validates every registered persona's `reasoning_mode`, `version_code`, and `telos_learning_strategy` against strict closed allowlists.",
                "Fails closed with `ProtocolValidationError` when an unknown philosopher identity, unconfirmed version code, or invalid mode override is requested.",
            ),
            residual_risks=(
                "Per-message model overrides are further constrained by `ModelGateway` role allowlists.",
            ),
            corecursion_layer="Layer 2: Polycontextural Router & Persona Identity",
            upstream_origin="Evercursion Core",
        )

    def _load_registry(self) -> None:
        raw_text = self._config_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
        if not isinstance(data, dict) or "personas" not in data:
            raise ProtocolValidationError(
                "Invalid persona registry YAML structure: missing 'personas' mapping.",
                vector_id="P.1",
                component_id="persona_registry",
            )
        self._email_domain = str(data.get("email_domain", "evercursion.ai")).strip().lower()
        self._default_persona_id = str(data.get("default_persona_id", "Gotthard014")).strip()

        raw_personas = data["personas"]
        if not isinstance(raw_personas, Mapping) or not raw_personas:
            raise ProtocolValidationError(
                "Persona registry contains zero persona configurations.",
                vector_id="P.1",
                component_id="persona_registry",
            )

        loaded: Dict[str, PersonaConfiguration] = {}
        for pid, pmap in raw_personas.items():
            if not isinstance(pmap, Mapping):
                continue
            first_name = str(pmap.get("philosopher_first_name", "")).strip()
            version_code = str(pmap.get("version_code", "")).strip()
            reasoning_mode = str(pmap.get("reasoning_mode", "")).strip()
            telos_strategy = str(pmap.get("telos_learning_strategy", "remembering")).strip()

            if not first_name.isalpha() or len(version_code) != 3 or not version_code.isdigit():
                raise ProtocolValidationError(
                    f"Persona '{pid}' has invalid philosopher_first_name ('{first_name}') or version_code ('{version_code}').",
                    vector_id="P.1",
                    component_id="persona_registry",
                )
            if reasoning_mode not in VALID_REASONING_MODES:
                raise ProtocolValidationError(
                    f"Persona '{pid}' specifies unsupported reasoning_mode '{reasoning_mode}'.",
                    vector_id="P.1",
                    component_id="persona_registry",
                )
            if telos_strategy not in VALID_TELOS_STRATEGIES:
                raise ProtocolValidationError(
                    f"Persona '{pid}' specifies unsupported telos_learning_strategy '{telos_strategy}'.",
                    vector_id="P.1",
                    component_id="persona_registry",
                )

            cfg = PersonaConfiguration(
                persona_id=str(pid),
                philosopher_first_name=first_name,
                philosopher_full_name=str(pmap.get("philosopher_full_name", first_name)).strip(),
                version_code=version_code,
                reasoning_mode=reasoning_mode,
                engine_model_role=str(pmap.get("engine_model_role", "answerer")).strip(),
                default_engine_model=str(pmap.get("default_engine_model", "gpt-5.4-nano")).strip(),
                judge_model_role=str(pmap.get("judge_model_role", "meta_judge")).strip(),
                default_judge_model=str(pmap.get("default_judge_model", "gpt-5.4")).strip(),
                reflexion_depth=int(pmap.get("reflexion_depth", 1)),
                meta_cycles=int(pmap.get("meta_cycles", 2)),
                telos_learning_strategy=telos_strategy,
                pre_gate_enabled=bool(pmap.get("pre_gate_enabled", True)),
                ux_greeting_style=str(pmap.get("ux_greeting_style", "warm_philosophical_friend")).strip(),
                description=str(pmap.get("description", "")).strip(),
            )
            loaded[cfg.persona_id.lower()] = cfg

        self._personas = loaded

    @property
    def email_domain(self) -> str:
        return self._email_domain

    def list_personas(self) -> Tuple[PersonaConfiguration, ...]:
        """Return all registered `PersonaConfiguration` objects sorted by `persona_id`."""
        return tuple(self._personas[k] for k in sorted(self._personas.keys()))

    def get_by_id(self, persona_id: str) -> PersonaConfiguration:
        """Look up a confirmed persona by its ID (e.g., `'Gotthard014'` or `'Georg014'`)."""
        key = str(persona_id).strip().lower()
        if key not in self._personas:
            raise ProtocolValidationError(
                f"Unconfirmed or unknown persona configuration '{persona_id}'.",
                vector_id="P.1",
                component_id="persona_registry",
            )
        return self._personas[key]

    def resolve_by_name_and_version(
        self,
        philosopher_first_name: str,
        version_code: str = "014",
    ) -> PersonaConfiguration:
        """Resolve a persona from `<PhilosopherFirstName>` and `<Version3Digits>`."""
        candidate_id = f"{philosopher_first_name.strip()}{version_code.strip()}"
        return self.get_by_id(candidate_id)

    def resolve_by_philosopher_or_mode(
        self,
        target: str,
        *,
        fallback_version: str = "014",
    ) -> PersonaConfiguration:
        """Resolve a persona when a user asks to switch to e.g. 'Hegel', 'Georg', 'Guenther', or 'Gotthard'."""
        cleaned = target.strip().lower()
        alias_map = {
            "guenther": "Gotthard",
            "günther": "Gotthard",
            "gotthard": "Gotthard",
            "hegel": "Georg",
            "georg": "Georg",
            "foerster": "Heinz",
            "heinz": "Heinz",
            "noether": "Emmy",
            "emmy": "Emmy",
            "luhmann": "Niklas",
            "niklas": "Niklas",
        }
        first_name = alias_map.get(cleaned, target.strip().capitalize())
        return self.resolve_by_name_and_version(first_name, fallback_version)

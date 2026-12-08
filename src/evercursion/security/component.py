"""Base SecureComponent contract and self-assessment metadata for the Karpathy Wiki.

Every security guard, kernel mediator, protocol adapter, storage repository, and
Co-Recursion engine in `evercursionProto` inherits from `SecureComponent` and
declares its privilege ring, Co-Recursion architectural layer, upstream provenance,
mitigated threat vectors, deterministic invariants, and dedicated security test module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar, Tuple


# Unicode bidirectional and zero-width characters used in Trojan Source attacks (CVE-2021-42574).
# Checked statically by the AST auditor and stripped at runtime by the audit log and email guards.
TROJAN_SOURCE_UNICODE_CHARS: frozenset[int] = frozenset(
    {
        0x202A,  # LEFT-TO-RIGHT EMBEDDING (LRE)
        0x202B,  # RIGHT-TO-LEFT EMBEDDING (RLE)
        0x202D,  # LEFT-TO-RIGHT OVERRIDE (LRO)
        0x202E,  # RIGHT-TO-LEFT OVERRIDE (RLO)
        0x2066,  # LEFT-TO-RIGHT ISOLATE (LRI)
        0x2067,  # RIGHT-TO-LEFT ISOLATE (RLI)
        0x2068,  # FIRST STRONG ISOLATE (FSI)
        0x202C,  # POP DIRECTIONAL FORMATTING (PDF)
        0x2069,  # POP DIRECTIONAL ISOLATE (PDI)
        0x200B,  # ZERO WIDTH SPACE (ZWSP)
        0x200C,  # ZERO WIDTH NON-JOINER (ZWNJ)
        0x200D,  # ZERO WIDTH JOINER (ZWJ)
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM)
    }
)


@dataclass(frozen=True, slots=True)
class ComponentSecurityAssessment:
    """Immutable security and architectural assessment contract feeding the Karpathy Wiki.

    Attributes:
        component_id: Unique snake_case identifier for the component (e.g., ``"security_kernel"``).
        title: Human-readable title describing the component's role.
        ring_level: Privilege ring (`0` = Kernel, `1` = Sovereign, `2` = Orchestrator/Core, `3` = Worker).
        source_path: Relative repository path to the Python module defining this component.
        security_test_path: Relative repository path to the dedicated adversarial `test_sec_*.py` module.
        threat_vectors: Tuple of threat vector identifiers mitigated by this component.
        summary: Detailed architectural and security summary.
        enforced_invariants: Tuple of deterministic invariants enforced at runtime or compile time.
        residual_risks: Tuple of known boundary conditions and defense-in-depth pairings.
        corecursion_layer: Co-Recursion architectural layer (e.g., ``"Layer 6: Deterministic Authority"``).
        upstream_origin: Provenance repository from which the method was adapted (e.g., ``"ActiveSecHarness"``).
    """

    component_id: str
    title: str
    ring_level: int
    source_path: str
    security_test_path: str
    threat_vectors: Tuple[str, ...]
    summary: str
    enforced_invariants: Tuple[str, ...]
    residual_risks: Tuple[str, ...]
    corecursion_layer: str = "Layer 6: Deterministic Authority Harness"
    upstream_origin: str = "ActiveSecHarness"


class SecureComponent(ABC):
    """Abstract base class for all verifiable components in Evercursion.

    Whenever a concrete subclass of `SecureComponent` is imported, `__init_subclass__`
    automatically validates and registers its `ComponentSecurityAssessment` in the
    process-wide registry so `WikiManager` can audit its AST, verify its SHA-256
    digest, and execute its dedicated adversarial security tests.
    """

    _REGISTRY: ClassVar[dict[str, type[SecureComponent]]] = {}

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        # Only register concrete subclasses that define their own `security_assessment`.
        if cls.security_assessment is not SecureComponent.security_assessment:
            assessment = cls.security_assessment()
            if assessment is not None:
                SecureComponent._REGISTRY[assessment.component_id] = cls

    @classmethod
    @abstractmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        """Return the static security and architectural assessment metadata for this component."""

    @classmethod
    def registered_components(cls) -> dict[str, type[SecureComponent]]:
        """Return a shallow copy of all registered concrete `SecureComponent` subclasses."""
        return dict(cls._REGISTRY)

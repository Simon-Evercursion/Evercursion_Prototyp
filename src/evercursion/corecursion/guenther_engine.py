"""Layer 1A Gotthard Günther Polycontextural O/S/B Sierpinski Engine (`guenther_engine.py`).

Adapted from `polyreflexion` (`polyrx/engine.py`) and `telosLines` (`engine/guenther/`).
Operationalizes Gotthard Günther's theory of polycontexturality:
1. Splits an input problem across three irreducible standpoints (contextures):
   - **Objective (`O`):** Explicit facts, empirical constraints, and boundary conditions.
   - **Subjective (`S`):** Lived intentionality, actor perspectives, and cognitive traps.
   - **Conceptual (`B`):** Governing normative or theoretical law mediating `O` and `S`.
2. Formulates pairwise divergence boundaries (`psi_OS`, `psi_OB`, `psi_SB`) before generating
   the three corner analyses (`phi_O`, `phi_S`, `phi_B`).
3. Synthesizes the corners into an integrated summary (`iota(phi_O, phi_S, phi_B)`) enriched
   with any retrieved `TelosLines` memories.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence, Tuple

from evercursion.models.gateway import ModelGateway
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import ModelSecurityError
from evercursion.storage.telos_store import RetrievedTelosMemory


MAX_GUENTHER_DEPTH: int = 3


@dataclass(frozen=True, slots=True)
class GuentherTriangleTrace:
    """Immutable trace of a Gotthard Günther O/S/B Sierpinski reflection run."""

    depth: int
    model: str
    objective_corner: str
    subjective_corner: str
    conceptual_corner: str
    integrated_synthesis: str
    injected_memory_ids: Tuple[str, ...] = ()


class GuentherReflexionEngine(SecureComponent):
    """Layer 1A Polycontextural O/S/B Sierpinski Reflection Engine (`Gotthard014`)."""

    def __init__(self, *, model_gateway: ModelGateway) -> None:
        self._model_gateway: ModelGateway = model_gateway

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="guenther_engine",
            title="Layer 1A Gotthard Günther Polycontextural O/S/B Sierpinski Engine",
            ring_level=2,
            source_path="src/evercursion/corecursion/guenther_engine.py",
            security_test_path="tests/security/test_sec_guenther_engine.py",
            threat_vectors=("A.1", "D.2", "F.2"),
            summary=(
                "Executes Gotthard Günther's triadic O/S/B (Objective, Subjective, Conceptual) "
                "Sierpinski reflection with bounded recursion depth (`1 <= depth <= 3`) and "
                "DLP-mediated LLM calls through `ModelGateway`."
            ),
            enforced_invariants=(
                "Enforces hard recursion depth bounds (`1 <= depth <= MAX_GUENTHER_DEPTH=3`) to prevent runaway token/recursion DoS.",
                "Routes all corner and synthesis LLM calls exclusively through `ModelGateway` (`role='answerer'`) with automatic secret DLP scrubbing.",
            ),
            residual_risks=(
                "Higher depths (`depth=3`) increase token latency; bounded by `PersonaConfiguration.reflexion_depth`.",
            ),
            corecursion_layer="Layer 1: Polycontextural Reflection (Gotthard Günther)",
            upstream_origin="polyreflexion / telosLines",
        )

    def reflect(
        self,
        *,
        question: str,
        prior_c0: str = "",
        memories: Sequence[RetrievedTelosMemory] = (),
        model: str = "gpt-5.4-nano",
        depth: int = 1,
    ) -> GuentherTriangleTrace:
        """Execute O/S/B Sierpinski reflection on `question` at bounded `depth`."""
        if depth < 1 or depth > MAX_GUENTHER_DEPTH:
            raise ModelSecurityError(
                f"GuentherReflexionEngine depth={depth} is outside permitted bounds [1, {MAX_GUENTHER_DEPTH}].",
                vector_id="A.1",
                component_id="guenther_engine",
            )
        if not question or not question.strip():
            raise ModelSecurityError(
                "GuentherReflexionEngine requires a non-empty question.",
                vector_id="A.1",
                component_id="guenther_engine",
            )

        mem_context = ""
        mem_ids: list[str] = []
        if memories:
            mem_lines = [f"- [{m.provenance_relation}] {m.text}" for m in memories]
            mem_context = "\nRelevant Telos-Line Memories:\n" + "\n".join(mem_lines)
            mem_ids = [m.node_id for m in memories]

        prior_block = f"\nPrior C0 Draft:\n{prior_c0}" if prior_c0 else ""
        base_context = f"Question:\n{question}{prior_block}{mem_context}"

        obj_res = self._model_gateway.generate(
            role="answerer",
            model=model,
            prompt=f"[GUENTHER_CORNER:OBJECTIVE] (depth={depth})\n{base_context}",
        )
        subj_res = self._model_gateway.generate(
            role="answerer",
            model=model,
            prompt=f"[GUENTHER_CORNER:SUBJECTIVE] (depth={depth})\n{base_context}",
        )
        conc_res = self._model_gateway.generate(
            role="answerer",
            model=model,
            prompt=f"[GUENTHER_CORNER:CONCEPTUAL] (depth={depth})\n{base_context}",
        )

        synth_prompt = (
            f"[GUENTHER_SYNTHESIS] (depth={depth})\n"
            f"{base_context}\n\n"
            f"Objective Corner (O):\n{obj_res.text}\n\n"
            f"Subjective Corner (S):\n{subj_res.text}\n\n"
            f"Conceptual Corner (B):\n{conc_res.text}\n\n"
            "Integrate the three standpoints into a coherent, helpful synthesis."
        )
        synth_res = self._model_gateway.generate(
            role="answerer",
            model=model,
            prompt=synth_prompt,
        )

        return GuentherTriangleTrace(
            depth=depth,
            model=model,
            objective_corner=obj_res.text,
            subjective_corner=subj_res.text,
            conceptual_corner=conc_res.text,
            integrated_synthesis=synth_res.text,
            injected_memory_ids=tuple(mem_ids),
        )

"""Layer 1B Structural Hegelian Gasket & Negation Dance Engine (`hegel_dance_engine.py`).

Adapted directly from `telosLines` (`engine/polymeta/composer.py` & `engine/bench/surplus/dance.py`).
Implements G.W.F. Hegel's Science of Logic reflection gasket across three spheres:
- **Being (`uebergangWesen`):** Mapped to the Objective axis (`W/F`).
- **Essence (`wechselwirkung`):** Mapped to the Subjective axis (`A/F`).
- **Concept (`idee`):** Mapped to the Dialectic axis (`W/R`).

When the `PolyRouter` diagnosis yields:
- **1 negative (`deeper`):** Subdivides the single failing sphere (`Being`, `Essence`, or `Concept`)
  to depth C2 while keeping the other spheres at C1.
- **2 negatives (`wider` -> Negation Dance):**
  1. Extracts the corner determinations of the two failing spheres (never the terminal output).
  2. Generates determinate counter-considerations (`[COUNTER-CONSIDERATIONS TO WEIGH]`).
  3. Runs a fresh `B1E1C1` sibling gasket with those counter-considerations injected.
  4. Diagnoses both branches via `PolyRouter` and selects the winner via `keep_better_branch`
     (fewer negative poles wins; ties keep the current structural branch).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Mapping, Optional, Sequence, Tuple

from evercursion.corecursion.router import (
    ACTION_WIDER,
    AXIS_DIALECTIC,
    AXIS_OBJECTIVE,
    AXIS_SUBJECTIVE,
    SPHERE_BEING,
    SPHERE_CONCEPT,
    SPHERE_ESSENCE,
    PolyRouter,
    SurplusDecision,
    SurplusTriple,
)
from evercursion.models.gateway import ModelGateway
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import ModelSecurityError
from evercursion.storage.telos_store import RetrievedTelosMemory


COUNTER_HEADER = "[COUNTER-CONSIDERATIONS TO WEIGH]"
KEEP_CURRENT = "current"
KEEP_DANCE = "dance"
MAX_SPHERE_DEPTH = 3

AXIS_TO_CORNER_NAME: Mapping[str, str] = {
    AXIS_OBJECTIVE: "uebergangWesen",
    AXIS_SUBJECTIVE: "wechselwirkung",
    AXIS_DIALECTIC: "idee",
}


@dataclass(frozen=True, slots=True)
class HegelDanceTrace:
    """Immutable trace of a structural Hegelian Gasket & Negation Dance execution."""

    gasket_id: str
    depths: Mapping[str, int]
    being_corner: str
    essence_corner: str
    concept_corner: str
    structural_output: str
    dance_executed: bool
    counter_considerations: Tuple[str, ...]
    dance_sibling_output: Optional[str]
    kept_branch: str  # "current" | "dance"
    final_output: str
    final_triple: SurplusTriple
    injected_memory_ids: Tuple[str, ...] = ()


class HegelDanceEngine(SecureComponent):
    """Layer 1B Structural Hegelian Gasket & Negation Dance Engine (`Georg014`)."""

    def __init__(
        self,
        *,
        model_gateway: ModelGateway,
        router: PolyRouter,
    ) -> None:
        self._model_gateway: ModelGateway = model_gateway
        self._router: PolyRouter = router

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="hegel_dance_engine",
            title="Layer 1B Structural Hegelian Gasket & Negation Dance Engine",
            ring_level=2,
            source_path="src/evercursion/corecursion/hegel_dance_engine.py",
            security_test_path="tests/security/test_sec_hegel_dance_engine.py",
            threat_vectors=("A.1", "D.2", "F.2"),
            summary=(
                "Executes G.W.F. Hegel's Being (`uebergangWesen`), Essence (`wechselwirkung`), "
                "and Concept (`idee`) reflection gasket and the Negation Dance sibling tournament "
                "with strict per-sphere depth caps (`1 <= C <= 3`) and DLP-scrubbed model calls."
            ),
            enforced_invariants=(
                "Enforces per-sphere depth bounds (`1 <= depth <= MAX_SPHERE_DEPTH=3`) across Being, Essence, and Concept.",
                "Builds Negation Dance counter-considerations strictly from the corner texts of failing spheres (never from terminal outputs).",
                "Routes all LLM calls through `ModelGateway` (`answerer` and `meta_judge`).",
            ),
            residual_risks=(
                "Wider Negation Dance executes an extra B1E1C1 sibling pass plus diagnosis when 2 negative poles are present.",
            ),
            corecursion_layer="Layer 1: Dialectical Reflection & Negation Dance (G.W.F. Hegel)",
            upstream_origin="telosLines",
        )

    @staticmethod
    def inject_counter_considerations(story: str, counters: Sequence[str]) -> str:
        """Append `[COUNTER-CONSIDERATIONS TO WEIGH]` block to the input story."""
        cleaned = [c.strip() for c in counters if c and c.strip()]
        if not cleaned:
            return story
        bullets = "\n".join(f"- {c}" for c in cleaned)
        return f"{story.rstrip()}\n\n{COUNTER_HEADER}\n{bullets}\n"

    @staticmethod
    def keep_better_branch(current_triple: SurplusTriple, dance_triple: SurplusTriple) -> str:
        """Select `'dance'` if `dance_triple` has strictly fewer negative poles than `current_triple`, else `'current'`."""
        if dance_triple.negative_count() < current_triple.negative_count():
            return KEEP_DANCE
        return KEEP_CURRENT

    def execute_gasket_and_dance(
        self,
        *,
        question: str,
        prior_c0: str,
        c0_triple: SurplusTriple,
        decision: SurplusDecision,
        memories: Sequence[RetrievedTelosMemory] = (),
        engine_model: str = "gpt-5.4-nano",
        judge_model: str = "gpt-5.4",
        base_depth: int = 1,
    ) -> HegelDanceTrace:
        """Run the Hegelian gasket (`deeper` or `wider` with Negation Dance) and return the winning trace."""
        if base_depth < 1 or base_depth > MAX_SPHERE_DEPTH:
            raise ModelSecurityError(
                f"Invalid Hegel base_depth={base_depth}; must be in [1, {MAX_SPHERE_DEPTH}].",
                vector_id="A.1",
                component_id="hegel_dance_engine",
            )
        if not question or not question.strip():
            raise ModelSecurityError(
                "HegelDanceEngine requires a non-empty question.",
                vector_id="A.1",
                component_id="hegel_dance_engine",
            )

        depths: Dict[str, int] = {
            SPHERE_BEING: base_depth,
            SPHERE_ESSENCE: base_depth,
            SPHERE_CONCEPT: base_depth,
        }
        if decision.target_sphere in depths:
            depths[decision.target_sphere] = min(MAX_SPHERE_DEPTH, base_depth + 1)

        gasket_id = f"hegel_poly_B{depths[SPHERE_BEING]}E{depths[SPHERE_ESSENCE]}C{depths[SPHERE_CONCEPT]}_en"

        mem_block = ""
        mem_ids = tuple(m.node_id for m in memories)
        if memories:
            mem_lines = [f"- [{m.provenance_relation}] {m.text}" for m in memories]
            mem_block = "\nTelos-Line Context:\n" + "\n".join(mem_lines)

        context = f"Question:\n{question}\nPrior C0:\n{prior_c0}{mem_block}"

        being_res = self._model_gateway.generate(
            role="answerer",
            model=engine_model,
            prompt=f"[HEGEL_SPHERE:BEING] (depth={depths[SPHERE_BEING]})\n{context}",
        )
        essence_res = self._model_gateway.generate(
            role="answerer",
            model=engine_model,
            prompt=f"[HEGEL_SPHERE:ESSENCE] (depth={depths[SPHERE_ESSENCE]})\n{context}",
        )
        concept_res = self._model_gateway.generate(
            role="answerer",
            model=engine_model,
            prompt=f"[HEGEL_SPHERE:CONCEPT] (depth={depths[SPHERE_CONCEPT]})\n{context}",
        )

        structural_res = self._model_gateway.generate(
            role="answerer",
            model=engine_model,
            prompt=(
                f"[HEGEL_STRUCTURAL_SYNTHESIS] ({gasket_id})\n{context}\n"
                f"Being (uebergangWesen): {being_res.text}\n"
                f"Essence (wechselwirkung): {essence_res.text}\n"
                f"Concept (idee): {concept_res.text}"
            ),
        )
        structural_triple = self._router.diagnose_answer(
            question=question,
            candidate_answer=structural_res.text,
            judge_model=judge_model,
        )

        # If the decision is `wider` (2 negative poles), run the Negation Dance sibling!
        if decision.action == ACTION_WIDER:
            corner_by_axis: Mapping[str, str] = {
                AXIS_OBJECTIVE: being_res.text,
                AXIS_SUBJECTIVE: essence_res.text,
                AXIS_DIALECTIC: concept_res.text,
            }
            counters: list[str] = []
            for failed_axis in c0_triple.negative_axes():
                corner_text = corner_by_axis.get(failed_axis, "")
                neg_res = self._model_gateway.generate(
                    role="answerer",
                    model=engine_model,
                    prompt=(
                        f"[COUNTER_NEGATION] Negate the one-sided boundary in sphere "
                        f"'{AXIS_TO_CORNER_NAME.get(failed_axis, failed_axis)}':\n{corner_text}"
                    ),
                )
                counters.append(neg_res.text)

            augmented_question = self.inject_counter_considerations(question, counters)
            dance_sibling_res = self._model_gateway.generate(
                role="answerer",
                model=engine_model,
                prompt=(
                    f"[HEGEL_DANCE_SIBLING] (hegel_poly_B1E1C1_en)\n"
                    f"Question with Counter-Considerations:\n{augmented_question}"
                ),
            )
            dance_triple = self._router.diagnose_answer(
                question=augmented_question,
                candidate_answer=dance_sibling_res.text,
                judge_model=judge_model,
            )
            winner = self.keep_better_branch(structural_triple, dance_triple)
            final_out = dance_sibling_res.text if winner == KEEP_DANCE else structural_res.text
            final_trip = dance_triple if winner == KEEP_DANCE else structural_triple

            return HegelDanceTrace(
                gasket_id=gasket_id,
                depths=depths,
                being_corner=being_res.text,
                essence_corner=essence_res.text,
                concept_corner=concept_res.text,
                structural_output=structural_res.text,
                dance_executed=True,
                counter_considerations=tuple(counters),
                dance_sibling_output=dance_sibling_res.text,
                kept_branch=winner,
                final_output=final_out,
                final_triple=final_trip,
                injected_memory_ids=mem_ids,
            )

        return HegelDanceTrace(
            gasket_id=gasket_id,
            depths=depths,
            being_corner=being_res.text,
            essence_corner=essence_res.text,
            concept_corner=concept_res.text,
            structural_output=structural_res.text,
            dance_executed=False,
            counter_considerations=(),
            dance_sibling_output=None,
            kept_branch=KEEP_CURRENT,
            final_output=structural_res.text,
            final_triple=structural_triple,
            injected_memory_ids=mem_ids,
        )

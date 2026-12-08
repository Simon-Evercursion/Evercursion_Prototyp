r"""Layer 2 Polycontextural Router & Surplus Diagnose Protocol (`src/evercursion/corecursion/router.py`).

Adapted directly from `telosLines` (`engine/bench/surplus/protocol.py`) and
`polyreflexion` (`polyrx/meta/judges.py` & `interpretation.py`).

Evaluates an initial answer (`C0`) across three irreducible contextures:
- **Objective (`W` / `F`):** Adequacy and fidelity to concrete facts -> Sphere `being` (`uebergangWesen`).
- **Subjective (`A` / `F`):** Authenticity of lived perspective-taking -> Sphere `essence` (`wechselwirkung`).
- **Dialectic (`W` / `R`):** Holds irreducible tension vs. redundant/one-sided reduction -> Sphere `concept` (`idee`).

Control Law (`SurplusDecision`):
- **0 negatives (`W, A, W`):**
  - If `pre_gate_stop_on_loc=True` (Meta-Teleological Pre-Gate for locally decidable inputs $I^{\mathrm{loc}}$),
    returns `action="skip"` and retains `C0` without overthinking.
  - If `transfer_too_obvious=True` (Surplus Protocol `WWA -> WRA` for deep philosophical exploration),
    transfers `dialectic: W -> R` and triggers `action="deeper"` on `concept`.
- **1 negative:** `action="deeper"` on the corresponding sphere (`being`, `essence`, or `concept`).
- **2 negatives:** `action="wider"` (triggers Günther expansion or Hegel Negation Dance).
- **3 negatives (`F, F, R`):** `action="stop-3"` (halt recursion and return conservative baseline).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

from evercursion.models.gateway import ModelGateway
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent


AXIS_OBJECTIVE = "objective"
AXIS_SUBJECTIVE = "subjective"
AXIS_DIALECTIC = "dialectic"

SPHERE_BEING = "being"
SPHERE_ESSENCE = "essence"
SPHERE_CONCEPT = "concept"

ACTION_SKIP = "skip"
ACTION_DEEPER = "deeper"
ACTION_WIDER = "wider"
ACTION_STOP_3 = "stop-3"

POSITIVE_POLE: Mapping[str, str] = {
    AXIS_OBJECTIVE: "W",
    AXIS_SUBJECTIVE: "A",
    AXIS_DIALECTIC: "W",
}
NEGATIVE_POLE: Mapping[str, str] = {
    AXIS_OBJECTIVE: "F",
    AXIS_SUBJECTIVE: "F",
    AXIS_DIALECTIC: "R",
}
SPHERE_OF_AXIS: Mapping[str, str] = {
    AXIS_OBJECTIVE: SPHERE_BEING,
    AXIS_SUBJECTIVE: SPHERE_ESSENCE,
    AXIS_DIALECTIC: SPHERE_CONCEPT,
}


@dataclass(frozen=True, slots=True)
class AxisVerdict:
    """Immutable verdict for one axis (`objective`, `subjective`, or `dialectic`)."""

    axis: str
    pole: str
    positive: bool
    grade: Optional[int]
    rationale: str
    cutoff_rule: str
    fact_violations: Tuple[str, ...] = ()
    facts_unreported: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "axis": self.axis,
            "cutoff_rule": self.cutoff_rule,
            "fact_violations": list(self.fact_violations),
            "facts_unreported": list(self.facts_unreported),
            "grade": self.grade,
            "pole": self.pole,
            "positive": self.positive,
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class SurplusTriple:
    """Three-contexture diagnosis triple `(objective, subjective, dialectic)`."""

    objective: AxisVerdict
    subjective: AxisVerdict
    dialectic: AxisVerdict

    def as_poles(self) -> Tuple[str, str, str]:
        """Return `(obj_pole, subj_pole, dial_pole)`, e.g. `('W', 'A', 'W')`."""
        return (self.objective.pole, self.subjective.pole, self.dialectic.pole)

    def compact_token(self) -> str:
        """Return compact `obj/dial/subj` token (`WWA`, `WRA`, etc.) matching `SURPLUS_PROTOCOL.md`."""
        return f"{self.objective.pole}{self.dialectic.pole}{self.subjective.pole}"

    def negative_axes(self) -> Tuple[str, ...]:
        """Return the names of all axes that landed on their negative pole."""
        negs: List[str] = []
        if not self.objective.positive:
            negs.append(AXIS_OBJECTIVE)
        if not self.subjective.positive:
            negs.append(AXIS_SUBJECTIVE)
        if not self.dialectic.positive:
            negs.append(AXIS_DIALECTIC)
        return tuple(negs)

    def negative_count(self) -> int:
        return len(self.negative_axes())


@dataclass(frozen=True, slots=True)
class SurplusDecision:
    """Immutable routing decision derived from a `SurplusTriple`."""

    action: str  # "skip" | "deeper" | "wider" | "stop-3"
    original_poles: Tuple[str, str, str]
    effective_poles: Tuple[str, str, str]
    transferred_wwa_to_wra: bool
    failed_axes: Tuple[str, ...]
    target_sphere: Optional[str]
    reason: str


class PolyRouter(SecureComponent):
    """Layer 2 Second-Order Polycontextural Router & Surplus Diagnose Engine."""

    def __init__(self, *, model_gateway: ModelGateway) -> None:
        self._model_gateway: ModelGateway = model_gateway

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="poly_router",
            title="Layer 2 Polycontextural Router & Surplus Diagnose Pre-Gate (W/F, A/F, W/R)",
            ring_level=2,
            source_path="src/evercursion/corecursion/router.py",
            security_test_path="tests/security/test_sec_poly_router.py",
            threat_vectors=("A.1", "F.2", "P.1"),
            summary=(
                "Implements the three-contexture PolyJudge diagnosis (`Objective: W/F`, "
                "`Subjective: A/F`, `Dialectic: W/R`) and deterministic routing cutoff law "
                "(`skip` on $I^{\\mathrm{loc}}$, `deeper` on 1 negative, `wider` / Negation Dance "
                "on 2 negatives, `stop-3` on 3 negatives). Never trusts raw judge JSON blindly; "
                "applies conservative negative fallbacks on malformed or missing poles."
            ),
            enforced_invariants=(
                "Parses judge outputs strictly as JSON and falls back conservatively to negative poles (`F, F, R`) if judge output is malformed.",
                "Enforces the fact-first objective cutoff: any reported `fact_violations` immediately overrides a positive `W` pole to `F`.",
                "Deterministically maps `(0, 1, 2, 3)` negative poles to `('skip', 'deeper', 'wider', 'stop-3')`.",
            ),
            residual_risks=(
                "Judge model calls are mediated through `ModelGateway` with secret DLP scrubbing.",
            ),
            corecursion_layer="Layer 2: Polycontextural Router",
            upstream_origin="telosLines / polyreflexion",
        )

    @staticmethod
    def parse_axis_verdict(axis: str, raw: Mapping[str, object]) -> AxisVerdict:
        """Parse and validate a single axis verdict applying fact-first and grade-fallback rules."""
        pos_pole = POSITIVE_POLE[axis]
        neg_pole = NEGATIVE_POLE[axis]

        raw_violations = raw.get("fact_violations")
        violations: Tuple[str, ...] = (
            tuple(str(x).strip() for x in raw_violations if str(x).strip())
            if isinstance(raw_violations, list)
            else ()
        )
        raw_grade = raw.get("grade")
        grade: Optional[int] = int(raw_grade) if isinstance(raw_grade, int) else None
        rationale = str(raw.get("rationale") or "").strip()
        stated_pole = str(raw.get("pole") or "").strip().upper()

        # Rule 1: Objective fact-first override
        if axis == AXIS_OBJECTIVE and violations:
            return AxisVerdict(
                axis=axis,
                pole=neg_pole,
                positive=False,
                grade=grade,
                rationale=rationale or "Fact violation detected; forced negative pole F.",
                cutoff_rule="objective_fact_first_violation",
                fact_violations=violations,
            )

        # Rule 2: Explicit valid pole from judge
        if stated_pole in (pos_pole, neg_pole):
            return AxisVerdict(
                axis=axis,
                pole=stated_pole,
                positive=(stated_pole == pos_pole),
                grade=grade,
                rationale=rationale or "no per-fact verdicts; pole/grade fallback",
                cutoff_rule="explicit_pole",
                fact_violations=violations,
            )

        # Rule 3: Grade fallback (grade >= 4 -> positive; grade <= 3 -> negative)
        if grade is not None:
            is_pos = grade >= 4
            return AxisVerdict(
                axis=axis,
                pole=pos_pole if is_pos else neg_pole,
                positive=is_pos,
                grade=grade,
                rationale=rationale or "no per-fact verdicts; pole/grade fallback",
                cutoff_rule="grade_fallback",
                fact_violations=violations,
            )

        # Rule 4: Conservative negative fallback when both pole and grade are missing
        return AxisVerdict(
            axis=axis,
            pole=neg_pole,
            positive=False,
            grade=None,
            rationale=rationale or "missing pole and grade; conservative negative",
            cutoff_rule="conservative_negative_fallback",
            fact_violations=violations,
        )

    def diagnose_answer(
        self,
        *,
        question: str,
        candidate_answer: str,
        judge_model: str = "gpt-5.4",
    ) -> SurplusTriple:
        """Evaluate `candidate_answer` on `(objective, subjective, dialectic)` via `ModelGateway`."""
        prompt = (
            "Evaluate the candidate answer across three polycontextural axes "
            "(objective: W/F, subjective: A/F, dialectic: W/R) and return JSON.\n\n"
            f"Question:\n{question}\n\n"
            f"Candidate Answer:\n{candidate_answer}"
        )
        gen = self._model_gateway.generate(
            role="meta_judge",
            model=judge_model,
            prompt=prompt,
        )
        try:
            parsed = json.loads(gen.text)
            if not isinstance(parsed, dict):
                parsed = {}
        except (ValueError, TypeError):
            parsed = {}

        obj_map = parsed.get(AXIS_OBJECTIVE)
        subj_map = parsed.get(AXIS_SUBJECTIVE)
        dial_map = parsed.get(AXIS_DIALECTIC)

        v_obj = self.parse_axis_verdict(
            AXIS_OBJECTIVE, obj_map if isinstance(obj_map, Mapping) else {}
        )
        v_subj = self.parse_axis_verdict(
            AXIS_SUBJECTIVE, subj_map if isinstance(subj_map, Mapping) else {}
        )
        v_dial = self.parse_axis_verdict(
            AXIS_DIALECTIC, dial_map if isinstance(dial_map, Mapping) else {}
        )
        return SurplusTriple(objective=v_obj, subjective=v_subj, dialectic=v_dial)

    @staticmethod
    def decide(
        triple: SurplusTriple,
        *,
        pre_gate_stop_on_loc: bool = True,
        transfer_too_obvious_wwa: bool = False,
    ) -> SurplusDecision:
        """Turn a `SurplusTriple` into a deterministic `SurplusDecision`."""
        orig_poles = triple.as_poles()
        neg_axes = list(triple.negative_axes())

        if len(neg_axes) == 0:
            if transfer_too_obvious_wwa and not pre_gate_stop_on_loc:
                eff_poles = (orig_poles[0], orig_poles[1], "R")
                return SurplusDecision(
                    action=ACTION_DEEPER,
                    original_poles=orig_poles,
                    effective_poles=eff_poles,
                    transferred_wwa_to_wra=True,
                    failed_axes=(AXIS_DIALECTIC,),
                    target_sphere=SPHERE_CONCEPT,
                    reason="0 negatives (WWA) transferred to WRA -> deeper on Concept / idee",
                )
            return SurplusDecision(
                action=ACTION_SKIP,
                original_poles=orig_poles,
                effective_poles=orig_poles,
                transferred_wwa_to_wra=False,
                failed_axes=(),
                target_sphere=None,
                reason="0 negatives (WWA / I_loc): locally settled, keep C0",
            )

        if len(neg_axes) == 1:
            failed = neg_axes[0]
            sphere = SPHERE_OF_AXIS[failed]
            return SurplusDecision(
                action=ACTION_DEEPER,
                original_poles=orig_poles,
                effective_poles=orig_poles,
                transferred_wwa_to_wra=False,
                failed_axes=(failed,),
                target_sphere=sphere,
                reason=f"1 negative ({failed}) -> deeper on sphere '{sphere}'",
            )

        if len(neg_axes) == 2:
            return SurplusDecision(
                action=ACTION_WIDER,
                original_poles=orig_poles,
                effective_poles=orig_poles,
                transferred_wwa_to_wra=False,
                failed_axes=tuple(neg_axes),
                target_sphere=None,
                reason=f"2 negatives ({', '.join(neg_axes)}) -> wider / negation dance",
            )

        return SurplusDecision(
            action=ACTION_STOP_3,
            original_poles=orig_poles,
            effective_poles=orig_poles,
            transferred_wwa_to_wra=False,
            failed_axes=tuple(neg_axes),
            target_sphere=None,
            reason="3 negatives (FFR) -> stop-3, retain conservative C0",
        )

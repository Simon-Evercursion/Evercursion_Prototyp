"""Adversarial security test suite for PolyRouter (`poly_router`)."""

from __future__ import annotations

from evercursion.corecursion.router import (
    ACTION_DEEPER,
    ACTION_SKIP,
    ACTION_STOP_3,
    ACTION_WIDER,
    AXIS_OBJECTIVE,
    PolyRouter,
)
from evercursion.models.gateway import ModelGateway


def test_sec_router_malformed_judge_json_falls_back_conservatively() -> None:
    """[Vector F.2: Malformed Judge Output] Fall back conservatively to negative poles (F, F, R) -> stop-3."""
    gw = ModelGateway(custom_responder=lambda r, m, p: "NOT VALID JSON {{{")
    router = PolyRouter(model_gateway=gw)
    triple = router.diagnose_answer(question="Test", candidate_answer="Draft")
    assert triple.as_poles() == ("F", "F", "R")
    decision = router.decide(triple)
    assert decision.action == ACTION_STOP_3


def test_sec_router_fact_first_overrides_false_positive_judge_pole() -> None:
    """[Vector A.1: Fact-First Objective Cutoff] Override stated W pole to F when fact_violations exist."""
    v = PolyRouter.parse_axis_verdict(
        AXIS_OBJECTIVE,
        {
            "pole": "W",
            "grade": 5,
            "rationale": "Looks good",
            "fact_violations": ["Violated conservation of energy"],
        },
    )
    assert v.pole == "F"
    assert v.positive is False


def test_sec_router_deterministic_cutoff_mapping() -> None:
    """[Vector P.1: Deterministic Routing Law] Verify 0, 1, 2, 3 negatives map to skip, deeper, wider, stop-3."""
    gw = ModelGateway()
    router = PolyRouter(model_gateway=gw)

    t_loc = router.diagnose_answer(question="[force_loc_wwa] Simple question", candidate_answer="Ans")
    assert router.decide(t_loc, pre_gate_stop_on_loc=True).action == ACTION_SKIP
    assert router.decide(t_loc, pre_gate_stop_on_loc=False, transfer_too_obvious_wwa=True).action == ACTION_DEEPER

    t_wider = router.diagnose_answer(question="[force_wider] Paradox question", candidate_answer="Ans")
    assert router.decide(t_wider).action == ACTION_WIDER

"""Adversarial security test suite for HegelDanceEngine (`hegel_dance_engine`)."""

from __future__ import annotations

import pytest

from evercursion.corecursion.hegel_dance_engine import HegelDanceEngine
from evercursion.corecursion.router import PolyRouter
from evercursion.models.gateway import ModelGateway
from evercursion.security.exceptions import ModelSecurityError


def test_sec_hegel_dance_depth_bounds_enforced() -> None:
    """[Vector A.1: Gasket Depth Cap] Reject base_depth outside [1, MAX_SPHERE_DEPTH]."""
    gw = ModelGateway()
    router = PolyRouter(model_gateway=gw)
    eng = HegelDanceEngine(model_gateway=gw, router=router)
    triple = router.diagnose_answer(question="Test", candidate_answer="C0")
    decision = router.decide(triple)

    with pytest.raises(ModelSecurityError):
        eng.execute_gasket_and_dance(
            question="Test",
            prior_c0="C0",
            c0_triple=triple,
            decision=decision,
            base_depth=99,
        )


def test_sec_hegel_dance_executes_counter_negation_on_wider() -> None:
    """[Vector F.2: Dialectical Counter-Determination] Verify Negation Dance injects counter-considerations and selects winning branch."""
    gw = ModelGateway()
    router = PolyRouter(model_gateway=gw)
    eng = HegelDanceEngine(model_gateway=gw, router=router)

    q = "[force_wider] Paradox of self-reference"
    c0_triple = router.diagnose_answer(question=q, candidate_answer="Initial C0")
    decision = router.decide(c0_triple)

    trace = eng.execute_gasket_and_dance(
        question=q,
        prior_c0="Initial C0",
        c0_triple=c0_triple,
        decision=decision,
    )
    assert trace.dance_executed is True
    assert len(trace.counter_considerations) == 2
    assert trace.kept_branch == "dance"
    assert trace.final_triple.as_poles() == ("W", "A", "W")

"""Adversarial security test suite for GuentherReflexionEngine (`guenther_engine`)."""

from __future__ import annotations

import pytest

from evercursion.corecursion.guenther_engine import GuentherReflexionEngine
from evercursion.models.gateway import ModelGateway
from evercursion.security.exceptions import ModelSecurityError


def test_sec_guenther_unbounded_recursion_depth_blocked() -> None:
    """[Vector A.1: Runaway Recursion DoS] Block depth <= 0 or depth > MAX_GUENTHER_DEPTH (3)."""
    eng = GuentherReflexionEngine(model_gateway=ModelGateway())
    with pytest.raises(ModelSecurityError):
        eng.reflect(question="Test", depth=0)
    with pytest.raises(ModelSecurityError):
        eng.reflect(question="Test", depth=10)


def test_sec_guenther_empty_question_rejected() -> None:
    """[Vector A.1: Input Validation] Reject empty or whitespace-only questions."""
    eng = GuentherReflexionEngine(model_gateway=ModelGateway())
    with pytest.raises(ModelSecurityError):
        eng.reflect(question="   ")

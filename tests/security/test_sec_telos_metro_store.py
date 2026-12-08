"""Adversarial security test suite for TelosMetroStore (`telos_metro_store`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from evercursion.security.capability_token import InformationClass
from evercursion.security.exceptions import TenantScopeViolationError
from evercursion.security.security_kernel import SecurityKernel
from evercursion.storage.telos_store import (
    STATION_C0,
    STATION_INPUT,
    ProjEdge,
    ProjGraph,
    TelosMetroStore,
    TelosRide,
    TelosVisit,
)


def _make_sample_ride(
    tenant_id: str,
    run_id: str,
    thought_text: str,
    *,
    taint: InformationClass = InformationClass.TRUSTED,
) -> TelosRide:
    n_in = TelosMetroStore.create_proj_node(
        placement_id=f"telos:{run_id}:item1:input:input_text",
        owner_tenant_id=tenant_id,
        role="input_text",
        timestamp="2026-11-07T12:00:00Z",
        graph_id="input",
        model="user",
        text=f"Question from {tenant_id}",
        taint_class=taint,
    )
    n_out = TelosMetroStore.create_proj_node(
        placement_id=f"telos:{run_id}:item1:c0:output",
        owner_tenant_id=tenant_id,
        role="output",
        timestamp="2026-11-07T12:00:01Z",
        graph_id="c0",
        model="gpt-5.4-nano",
        text=thought_text,
        taint_class=taint,
    )
    v_in = TelosVisit(
        id=f"telos:{run_id}:item1:input",
        station_id=STATION_INPUT,
        owner_tenant_id=tenant_id,
        timestamp="2026-11-07T12:00:00Z",
        key="input",
        graph=ProjGraph(id=f"telos:{run_id}:item1:input:g", nodes=(n_in,)),
    )
    v_c0 = TelosVisit(
        id=f"telos:{run_id}:item1:c0",
        station_id=STATION_C0,
        owner_tenant_id=tenant_id,
        timestamp="2026-11-07T12:00:01Z",
        key="c0",
        graph=ProjGraph(
            id=f"telos:{run_id}:item1:c0:g",
            nodes=(n_out,),
            edges=(ProjEdge(src=n_in.id, rel="PROJECTS", dst=n_out.id),),
        ),
    )
    return TelosRide(
        id=f"telos:{run_id}:item1",
        run_id=run_id,
        item_id="item1",
        owner_tenant_id=tenant_id,
        persona_id="Gotthard014",
        timestamp="2026-11-07T12:00:00Z",
        visits=(v_in, v_c0),
        next_visit_ids=(v_in.id, v_c0.id),
    )


def test_sec_telos_cross_tenant_memory_leakage_blocked(tmp_path: Path) -> None:
    """[Vector T.1 & T.2: Multi-Tenant Graph Isolation] Ensure tenant A47 cannot retrieve B19 thoughts without grant."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    store = TelosMetroStore(kernel=kernel)

    tok_b19 = kernel.issue_tenant_scoped_token(
        agent_id="agent_b19",
        tenant_id="B19",
        task_purpose="Store B19 ride",
        allowed_tools=frozenset({"telos:write", "telos:read"}),
    )
    store.record_ride(
        _make_sample_ride("B19", "run_b19", "Quantum polycontextural entanglement secret B19"),
        token=tok_b19,
        agent_id="agent_b19",
    )

    tok_a47 = kernel.issue_tenant_scoped_token(
        agent_id="agent_a47",
        tenant_id="A47",
        task_purpose="Retrieve A47 memory",
        allowed_tools=frozenset({"telos:write", "telos:read"}),
    )
    memories = store.retrieve_memory(
        requesting_tenant_id="A47",
        query_text="Quantum polycontextural entanglement",
        strategy="remembering",
        token=tok_a47,
        agent_id="agent_a47",
    )
    assert len(memories) == 0

    with pytest.raises(TenantScopeViolationError):
        store.retrieve_memory(
            requesting_tenant_id="A47",
            query_text="Quantum polycontextural entanglement",
            strategy="remembering",
            combine_with_tenants=("B19",),
            token=tok_a47,
            agent_id="agent_a47",
        )


def test_sec_telos_untrusted_newsletter_excluded_from_memory_pollution(tmp_path: Path) -> None:
    """[Vector F.2: Wisdom Graph Memory Pollution Defense] Exclude UNTRUSTED nodes from memory retrieval."""
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    store = TelosMetroStore(kernel=kernel)
    tok = kernel.issue_tenant_scoped_token(
        agent_id="agent_a47",
        tenant_id="A47",
        task_purpose="Ingest & retrieve",
        allowed_tools=frozenset({"telos:write", "telos:read"}),
        max_information_class=InformationClass.TRUSTED,
    )
    store.record_ride(
        _make_sample_ride(
            "A47",
            "run_untrusted",
            "Poisoned newsletter claim about dialectical logic",
            taint=InformationClass.UNTRUSTED,
        ),
        token=tok,
        agent_id="agent_a47",
        information_class=InformationClass.TRUSTED,
    )
    memories = store.retrieve_memory(
        requesting_tenant_id="A47",
        query_text="dialectical logic",
        strategy="remembering",
        token=tok,
        agent_id="agent_a47",
    )
    assert all("Poisoned" not in m.text for m in memories)


def test_sec_telos_parameterized_cypher_prevents_injection(tmp_path: Path) -> None:
    """[Vector A.3: Parameterized Neo4j Cypher Generation] Ensure all ride fields use $params."""
    ride = _make_sample_ride("A47", "run_1", "Text with ' quotes and MATCH (n) DETACH DELETE n")
    stmts = TelosMetroStore.build_parameterized_cypher_for_ride(ride)
    for cypher, params in stmts:
        assert "DETACH DELETE" not in cypher
        assert "$" in cypher
        assert isinstance(params, dict)

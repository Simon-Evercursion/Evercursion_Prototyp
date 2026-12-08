"""Unit tests for GDPR TenantVault, TelosNodeIdentity, HITS/RandomWalk memory, and federated sharing."""

from __future__ import annotations

import json
from pathlib import Path

from evercursion.security.security_kernel import SecurityKernel
from evercursion.storage.telos_store import (
    TelosMetroStore,
    TelosNodeIdentity,
)
from evercursion.storage.tenant_vault import TenantVault
from tests.security.test_sec_telos_metro_store import _make_sample_ride


def test_telos_node_identity_content_vs_control_and_low_info_verdict() -> None:
    # 1. Substantive output text gets SHA-256 content identity scoped to tenant
    nid1, text1, dig1, is_c1 = TelosNodeIdentity.resolve(
        placement_id="telos:r1:i1:c0:output",
        tenant_scope="A47",
        role="output",
        text="Being transitions into Essence through reflection.  \r\n",
    )
    nid2, text2, dig2, is_c2 = TelosNodeIdentity.resolve(
        placement_id="telos:r2:i9:c0:output",
        tenant_scope="A47",
        role="output",
        text="Being transitions into Essence through reflection.",
    )
    assert is_c1 is True and is_c2 is True
    assert nid1 == nid2
    assert text1 == text2
    assert len(dig1) == 64

    # Different tenant gets a distinct namespace prefix (no cross-tenant collision)
    nid_b19, _, _, _ = TelosNodeIdentity.resolve(
        placement_id="telos:r2:i9:c0:output",
        tenant_scope="B19",
        role="output",
        text="Being transitions into Essence through reflection.",
    )
    assert nid_b19 != nid1

    # 2. Control role keeps placement ID
    ctrl_id, _, _, is_ctrl = TelosNodeIdentity.resolve(
        placement_id="telos:r1:i1:diagnose:action",
        tenant_scope="A47",
        role="action",
        text='{"action": "deeper"}',
    )
    assert is_ctrl is False
    assert ctrl_id == "telos:r1:i1:diagnose:action"

    # 3. Low-information axis verdict keeps placement ID
    low_info_json = json.dumps(
        {
            "axis": "objective",
            "pole": "W",
            "positive": True,
            "rationale": "no per-fact verdicts; pole/grade fallback",
            "cutoff_rule": "fact-first",
            "fact_violations": [],
            "facts_unreported": [],
        }
    )
    verdict_id, _, _, is_v = TelosNodeIdentity.resolve(
        placement_id="telos:r1:i1:diagnose:diagnose_obj",
        tenant_scope="A47",
        role="diagnose_obj",
        text=low_info_json,
    )
    assert is_v is False
    assert verdict_id == "telos:r1:i1:diagnose:diagnose_obj"


def test_telos_federated_sharing_between_two_users(tmp_path: Path) -> None:
    kernel = SecurityKernel(workspace_dir=str(tmp_path))
    store = TelosMetroStore(kernel=kernel)
    vault = TenantVault(kernel=kernel)

    # User B19 stores a thought in TelosMetroStore and a document in TenantVault
    tok_b19 = kernel.issue_tenant_scoped_token(
        agent_id="georg_b19",
        tenant_id="B19",
        task_purpose="B19 reflection",
        allowed_tools=frozenset({"telos:write", "telos:read", "fs:write", "fs:read"}),
    )
    store.record_ride(
        _make_sample_ride(
            "B19",
            "run_b19",
            "Gotthard Guenther polycontexturality mediates subjective and objective contextures.",
        ),
        token=tok_b19,
        agent_id="georg_b19",
    )
    vault.write_text_file(
        tenant_id="B19",
        category="documents",
        filename="shared_theory.md",
        content="Shared polycontextural notes from B19.",
        token=tok_b19,
        agent_id="georg_b19",
    )

    # User B19 grants federation access to User A47
    kernel.tenant_scope_guard.issue_federation_grant(
        owner_tenant_id="B19",
        grantee_tenant_id="A47",
        ttl_seconds=3600.0,
    )

    # User A47 issues a token with extra_tenants=("B19",) and combines Telos-Lines
    tok_a47 = kernel.issue_tenant_scoped_token(
        agent_id="gotthard_a47",
        tenant_id="A47",
        extra_tenants=("B19",),
        task_purpose="Combined A47+B19 reflection",
        allowed_tools=frozenset({"telos:write", "telos:read", "fs:read"}),
    )
    store.record_ride(
        _make_sample_ride(
            "A47",
            "run_a47",
            "Hegel negation dance deepens Being, Essence, and Concept spheres.",
        ),
        token=tok_a47,
        agent_id="gotthard_a47",
    )

    combined_hits = store.retrieve_memory(
        requesting_tenant_id="A47",
        query_text="polycontexturality and Hegel negation dance",
        strategy="remembering",
        combine_with_tenants=("B19",),
        token=tok_a47,
        agent_id="gotthard_a47",
    )
    owners = {m.owner_tenant_id for m in combined_hits}
    assert "A47" in owners and "B19" in owners

    combined_assoc = store.retrieve_memory(
        requesting_tenant_id="A47",
        query_text="polycontexturality",
        strategy="association",
        combine_with_tenants=("B19",),
        token=tok_a47,
        agent_id="gotthard_a47",
    )
    assert len(combined_assoc) >= 2

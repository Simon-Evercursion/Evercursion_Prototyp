# Component Assessment: `telos_metro_store`

> **Auto-Generated & Verified by `WikiManager` (`tools/wiki_sync.py`)** — Update the `ComponentSecurityAssessment` contract in [`src/evercursion/storage/telos_store.py`](../../src/evercursion/storage/telos_store.py) or the security test suite in [`tests/security/test_sec_telos_metro_store.py`](../../tests/security/test_sec_telos_metro_store.py).

---

## 1. Architecture & Security Posture Metadata

| Attribute | Value |
| :--- | :--- |
| **Component ID** | `telos_metro_store` |
| **Title** | Multi-Tenant Neo4j Telos-Lines Metro & GDS Wisdom Graph Store |
| **Privilege Ring** | **Ring 2** |
| **Co-Recursion Layer** | Layer 3 & 5: Self-Involving Wisdom Graph & Telos-Lines |
| **Upstream Provenance** | `telosLines` |
| **Mitigated Threat Vectors** | `T.1`, `T.2`, `F.2`, `D.2`, `A.3` |
| **Source File** | [`src/evercursion/storage/telos_store.py`](../../src/evercursion/storage/telos_store.py) (`sha256:872185007f3a`) |
| **Dedicated Security Test Suite** | [`tests/security/test_sec_telos_metro_store.py`](../../tests/security/test_sec_telos_metro_store.py) |
| **AST Static Safety Audit** | **CLEAN (Zero Forbidden Primitives)** |
| **Adversarial Security Verification** | **VERIFIED (PASS)** (3 test vectors) |

---

## 2. Architectural Summary

Implements the Telos-Lines Metro (`input`, `c0`, `diagnose`, `deeper_*`, `dance_sibling`, `guenther_osb`, `stop_*`), SHA-256 content-addressed `ProjNode` identity (`TelosNodeIdentity`), HITS (`remembering`) and Random-Walk (`association`) memory retrieval, and parameterized Neo4j Cypher generation under strict Ring-0 multi-tenant isolation and federated sharing grants.

---

## 3. Enforced Deterministic Invariants

- Every ride ingestion and memory retrieval call is mediated by `SecurityKernel.execute_tool_call` (`telos:write` / `telos:read`).
- Scopes content-addressed node IDs by tenant (`telos:text:<tenant_id>:<sha256>`) so private thoughts never collide or leak across unassociated tenants.
- Excludes `UNTRUSTED` (newsletter/external) nodes from polluting trusted `remembering` / `association` memory retrieval unless explicitly requested.
- Generates strictly parameterized Neo4j Cypher queries (`$tenant_id`, `$allowed_tenants`, `$node_id`), eliminating Cypher string-interpolation injection.

---

## 4. Dedicated Component Security Tests (`tests/security/test_sec_telos_metro_store.py`)

| Test Function | Verified Adversarial Vector & Invariant | Status |
| :--- | :--- | :--- |
| `test_sec_telos_cross_tenant_memory_leakage_blocked` | [Vector T.1 & T.2: Multi-Tenant Graph Isolation] Ensure tenant A47 cannot retrieve B19 thoughts without grant. | **PASS** |
| `test_sec_telos_untrusted_newsletter_excluded_from_memory_pollution` | [Vector F.2: Wisdom Graph Memory Pollution Defense] Exclude UNTRUSTED nodes from memory retrieval. | **PASS** |
| `test_sec_telos_parameterized_cypher_prevents_injection` | [Vector A.3: Parameterized Neo4j Cypher Generation] Ensure all ride fields use $params. | **PASS** |

---

## 5. Known Residual Risks & Defense-in-Depth Pairing

- When two tenants authorize a `TelosFederationGrant`, shared retrieval spans both tenants' `TRUSTED`/`SANITIZED` nodes until the grant expires or is revoked.

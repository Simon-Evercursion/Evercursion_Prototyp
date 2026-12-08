"""Multi-Tenant Neo4j Telos-Lines Metro & Wisdom Graph Store (`src/evercursion/storage/telos_store.py`).

Adapted directly from `telosLines` (`engine/telos/identity.py`, `stations.py`, `projections.py`,
`model.py`, and `memory/`) and extended for Evercursion's multi-tenant GDPR architecture:

1. **Shared Metro Stations (`STATION_IDS`):**
   Typed stations (`input`, `c0`, `diagnose`, `deeper_being`, `deeper_essence`, `deeper_concept`,
   `wider_ffw`, `wider_far`, `wider_wfr`, `dance_sibling`, `guenther_osb`, `stop_wwa`, `stop_ffr`, `stop_c3`).
2. **Tenant-Scoped Content Identity (`TelosNodeIdentity`):**
   Following `telosLines/engine/telos/identity.py`, a substantive thought node is identified by
   the untruncated SHA-256 hash of its normalized text (`telos:text:<tenant_scope>:<sha256>`),
   so identical thoughts within a user's namespace merge into one shared node (`SAME_AS` / `PROJECTS`
   without copying), while control nodes (`action`, `prior`), empty stubs, and low-information axis
   verdicts keep their per-placement ID (`telos:<run_id>:<item_id>:<station>:<role>`).
   Crucially, scoping content IDs by `<tenant_scope>` prevents cross-tenant deduplication side-channels
   between unrelated users (`A47` vs. `B19`).
3. **Three Learning / Memory Retrieval Strategies:**
   - `none`: Control condition, no graph retrieval.
   - `remembering`: HITS authority/hub scoring over the `PROJECTS` / `SAME_AS` graph (via Neo4j GDS
     `gds.hits.stream` or deterministic in-process HITS power iteration) filtered by embedding cosine similarity.
   - `association`: Seeded random walk from current line of thought filtered by embedding similarity.
4. **Combining Telos-Lines Across Users (`scope="shared"`):**
   When User `A47` holds a verified `TelosFederationGrant` from User `B19`, `retrieve_memory` and
   parameterized Cypher queries seamlessly traverse `owner_tenant_id IN $allowed_tenants`.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from evercursion.security.capability_token import CapabilityToken, InformationClass
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.exceptions import TenantScopeViolationError
from evercursion.security.security_kernel import SecurityKernel, ToolCallRequest


STATION_INPUT = "input"
STATION_C0 = "c0"
STATION_DIAGNOSE = "diagnose"
STATION_DEEPER_BEING = "deeper_being"
STATION_DEEPER_ESSENCE = "deeper_essence"
STATION_DEEPER_CONCEPT = "deeper_concept"
STATION_WIDER_FFW = "wider_ffw"
STATION_WIDER_FAR = "wider_far"
STATION_WIDER_WFR = "wider_wfr"
STATION_DANCE = "dance_sibling"
STATION_GUENTHER_OSB = "guenther_osb"
STATION_STOP_FFR = "stop_ffr"
STATION_STOP_WWA = "stop_wwa"
STATION_STOP_C3 = "stop_c3"

STATION_IDS: Tuple[str, ...] = (
    STATION_INPUT,
    STATION_C0,
    STATION_DIAGNOSE,
    STATION_DEEPER_BEING,
    STATION_DEEPER_ESSENCE,
    STATION_DEEPER_CONCEPT,
    STATION_WIDER_FFW,
    STATION_WIDER_FAR,
    STATION_WIDER_WFR,
    STATION_DANCE,
    STATION_GUENTHER_OSB,
    STATION_STOP_FFR,
    STATION_STOP_WWA,
    STATION_STOP_C3,
)

CONTROL_ROLES: Tuple[str, ...] = ("action", "prior")
GENERATED_RATIONALES: Tuple[str, ...] = (
    "no per-fact verdicts; pole/grade fallback",
    "missing pole and grade; conservative negative",
)
GENERATED_RATIONALE_PREFIXES: Tuple[str, ...] = ("judge error:",)
VERDICT_AXES: Tuple[str, ...] = ("objective", "subjective", "dialectic")
VERDICT_MARKER_KEYS: FrozenSet[str] = frozenset(
    {"axis", "pole", "positive", "rationale", "cutoff_rule"}
)


class TelosNodeIdentity:
    """Deterministic content-vs-placement node identity resolver adapted from `telosLines`."""

    @staticmethod
    def normalise(text: Optional[str]) -> str:
        """Unify line endings to `\\n`, strip trailing whitespace per line, and strip outer whitespace."""
        if not text:
            return ""
        unified = text.replace("\r\n", "\n").replace("\r", "\n")
        lines = [line.rstrip() for line in unified.split("\n")]
        return "\n".join(lines).strip()

    @classmethod
    def sha256_digest(cls, text: Optional[str]) -> str:
        """Compute the 64-character SHA-256 hex digest of normalized `text`."""
        canonical = cls.normalise(text)
        if not canonical:
            return ""
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def is_low_information_verdict(cls, canonical_text: str) -> bool:
        """Return True if `canonical_text` is an axis-verdict JSON envelope with no item-specific rationale."""
        stripped = canonical_text.lstrip()
        if not stripped.startswith("{"):
            return False
        try:
            payload = json.loads(stripped)
        except (ValueError, TypeError):
            return False
        if not isinstance(payload, dict) or not VERDICT_MARKER_KEYS.issubset(payload.keys()):
            return False
        axis = str(payload.get("axis") or "")
        if axis not in VERDICT_AXES:
            return False
        rationale = str(payload.get("rationale") or "").strip()
        fact_v = payload.get("fact_violations")
        fact_u = payload.get("facts_unreported")
        has_facts = bool(
            (isinstance(fact_v, list) and any(str(x).strip() for x in fact_v))
            or (isinstance(fact_u, list) and any(str(x).strip() for x in fact_u))
        )
        if has_facts:
            return False
        if not rationale or rationale in GENERATED_RATIONALES:
            return True
        return any(rationale.startswith(p) for p in GENERATED_RATIONALE_PREFIXES)

    @classmethod
    def resolve(
        cls,
        *,
        placement_id: str,
        tenant_scope: str,
        role: str,
        text: Optional[str],
    ) -> Tuple[str, str, str, bool]:
        """Resolve `(node_id, canonical_text, sha256_digest, is_content_identity)`."""
        canonical = cls.normalise(text)
        if (
            not canonical
            or role in CONTROL_ROLES
            or cls.is_low_information_verdict(canonical)
        ):
            return (placement_id, canonical, "", False)
        digest = cls.sha256_digest(canonical)
        return (f"telos:text:{tenant_scope}:{digest}", canonical, digest, True)


@dataclass(frozen=True, slots=True)
class ProjNode:
    """One inner-graph node inside a `TelosVisit` (`input_text`, `output`, `diagnose_*`, `action`, `prior`)."""

    id: str
    owner_tenant_id: str
    role: str
    timestamp: str
    graph_id: str
    model: str
    text: str = ""
    placement_id: str = ""
    text_sha256: str = ""
    content_identity: bool = False
    taint_class: InformationClass = InformationClass.TRUSTED
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ProjEdge:
    """Directed inner-graph projection edge (`PROJECTS`)."""

    src: str
    rel: str
    dst: str


@dataclass(frozen=True, slots=True)
class ProjGraph:
    """Inner projection graph for a single `TelosVisit`."""

    id: str
    nodes: Tuple[ProjNode, ...] = ()
    edges: Tuple[ProjEdge, ...] = ()
    same_as: Tuple[Tuple[str, str], ...] = ()

    def node_by_role(self, role: str) -> Optional[ProjNode]:
        for node in self.nodes:
            if node.role == role:
                return node
        return None


@dataclass(frozen=True, slots=True)
class TelosVisit:
    """A single station visit along a `TelosRide`."""

    id: str
    station_id: str
    owner_tenant_id: str
    timestamp: str
    key: str
    round_index: int = 0
    action: Optional[str] = None
    graph_id: Optional[str] = None
    model: Optional[str] = None
    poles: Tuple[str, ...] = ()
    stop_reason: Optional[str] = None
    graph: Optional[ProjGraph] = None


@dataclass(frozen=True, slots=True)
class TelosRide:
    """A complete multi-step thinking trajectory (`Ride`) through the Telos Metro."""

    id: str
    run_id: str
    item_id: str
    owner_tenant_id: str
    persona_id: str
    timestamp: str
    visits: Tuple[TelosVisit, ...] = ()
    next_visit_ids: Tuple[str, ...] = ()
    dance_of: Tuple[Tuple[str, str], ...] = ()
    kept: Tuple[Tuple[str, str], ...] = ()

    def station_path(self) -> Tuple[str, ...]:
        by_id = {v.id: v for v in self.visits}
        return tuple(by_id[vid].station_id for vid in self.next_visit_ids if vid in by_id)


@dataclass(frozen=True, slots=True)
class RetrievedTelosMemory:
    """A candidate prior thought retrieved from the Telos-Lines graph via HITS or Random Walk."""

    node_id: str
    owner_tenant_id: str
    role: str
    text: str
    graph_score: float
    similarity_score: float
    combined_score: float
    provenance_relation: str  # "REMEMBERED" (HITS) | "ASSOCIATED" (Random Walk)


class TelosMetroStore(SecureComponent):
    """Ring-0 mediated, multi-tenant Telos-Lines graph store and GDS memory retriever."""

    def __init__(self, *, kernel: SecurityKernel) -> None:
        self._kernel: SecurityKernel = kernel
        self._rides: Dict[str, TelosRide] = {}
        self._nodes: Dict[str, ProjNode] = {}
        self._edges: List[ProjEdge] = []
        self._same_as: List[Tuple[str, str]] = []

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="telos_metro_store",
            title="Multi-Tenant Neo4j Telos-Lines Metro & GDS Wisdom Graph Store",
            ring_level=2,
            source_path="src/evercursion/storage/telos_store.py",
            security_test_path="tests/security/test_sec_telos_metro_store.py",
            threat_vectors=("T.1", "T.2", "F.2", "D.2", "A.3"),
            summary=(
                "Implements the Telos-Lines Metro (`input`, `c0`, `diagnose`, `deeper_*`, "
                "`dance_sibling`, `guenther_osb`, `stop_*`), SHA-256 content-addressed `ProjNode` "
                "identity (`TelosNodeIdentity`), HITS (`remembering`) and Random-Walk (`association`) "
                "memory retrieval, and parameterized Neo4j Cypher generation under strict Ring-0 "
                "multi-tenant isolation and federated sharing grants."
            ),
            enforced_invariants=(
                "Every ride ingestion and memory retrieval call is mediated by `SecurityKernel.execute_tool_call` (`telos:write` / `telos:read`).",
                "Scopes content-addressed node IDs by tenant (`telos:text:<tenant_id>:<sha256>`) so private thoughts never collide or leak across unassociated tenants.",
                "Excludes `UNTRUSTED` (newsletter/external) nodes from polluting trusted `remembering` / `association` memory retrieval unless explicitly requested.",
                "Generates strictly parameterized Neo4j Cypher queries (`$tenant_id`, `$allowed_tenants`, `$node_id`), eliminating Cypher string-interpolation injection.",
            ),
            residual_risks=(
                "When two tenants authorize a `TelosFederationGrant`, shared retrieval spans both tenants' `TRUSTED`/`SANITIZED` nodes until the grant expires or is revoked.",
            ),
            corecursion_layer="Layer 3 & 5: Self-Involving Wisdom Graph & Telos-Lines",
            upstream_origin="telosLines",
        )

    @staticmethod
    def compute_embedding(text: str, dims: int = 32) -> Tuple[float, ...]:
        """Compute a deterministic, normalized shingle-hash embedding vector for offline & fast similarity."""
        vec = [0.0] * dims
        tokens = [t.lower() for t in text.split() if len(t) >= 2]
        if not tokens:
            return tuple(vec)
        for tok in tokens:
            digest = hashlib.sha256(tok.encode("utf-8")).digest()
            idx = digest[0] % dims
            sign = 1.0 if (digest[1] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return tuple(round(v / norm, 6) for v in vec)

    @staticmethod
    def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
        """Compute cosine similarity in `[-1.0, 1.0]` between two normalized vectors."""
        if not vec_a or not vec_b or len(vec_a) != len(vec_b):
            return 0.0
        return sum(a * b for a, b in zip(vec_a, vec_b))

    @staticmethod
    def create_proj_node(
        *,
        placement_id: str,
        owner_tenant_id: str,
        role: str,
        timestamp: str,
        graph_id: str,
        model: str,
        text: str = "",
        taint_class: InformationClass = InformationClass.TRUSTED,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> ProjNode:
        """Construct a `ProjNode` with deterministic content-or-placement identity."""
        node_id, canonical_text, digest, is_content = TelosNodeIdentity.resolve(
            placement_id=placement_id,
            tenant_scope=owner_tenant_id,
            role=role,
            text=text,
        )
        return ProjNode(
            id=node_id,
            owner_tenant_id=owner_tenant_id,
            role=role,
            timestamp=timestamp,
            graph_id=graph_id,
            model=model,
            text=canonical_text,
            placement_id=placement_id,
            text_sha256=digest,
            content_identity=is_content,
            taint_class=taint_class,
            extra=dict(extra or {}),
        )

    def record_ride(
        self,
        ride: TelosRide,
        *,
        token: CapabilityToken,
        agent_id: str,
        information_class: InformationClass = InformationClass.TRUSTED,
    ) -> TelosRide:
        """Mediate and store a complete `TelosRide` and its inner `ProjGraph`s."""
        valid_tenant = self._kernel.tenant_scope_guard.validate_tenant_id(ride.owner_tenant_id)
        all_texts = []
        for visit in ride.visits:
            if visit.graph is not None:
                for node in visit.graph.nodes:
                    if node.text:
                        all_texts.append(node.text)

        self._kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="telos:write",
                target_tenant_id=valid_tenant,
                arguments={"text": "\n".join(all_texts)},
            ),
            token=token,
            agent_id=agent_id,
            information_class=information_class,
        )

        self._rides[ride.id] = ride
        for visit in ride.visits:
            if visit.graph is None:
                continue
            for node in visit.graph.nodes:
                if node.owner_tenant_id != valid_tenant:
                    raise TenantScopeViolationError(
                        f"ProjNode owner '{node.owner_tenant_id}' mismatches ride owner '{valid_tenant}'.",
                        vector_id="T.1",
                        component_id="telos_metro_store",
                    )
                self._nodes[node.id] = node
            for edge in visit.graph.edges:
                self._edges.append(edge)
            for same_pair in visit.graph.same_as:
                self._same_as.append(same_pair)

        return ride

    def retrieve_memory(
        self,
        *,
        requesting_tenant_id: str,
        query_text: str,
        strategy: str = "remembering",
        combine_with_tenants: Tuple[str, ...] = (),
        token: CapabilityToken,
        agent_id: str,
        top_k: int = 5,
        similarity_threshold: float = -1.0,
        include_untrusted: bool = False,
        current_time: Optional[float] = None,
    ) -> Tuple[RetrievedTelosMemory, ...]:
        """Retrieve relevant prior `ProjNode` thoughts across authorized tenant scopes.

        Supports the three `telosLines` strategies:
        - `none`: Returns empty tuple `()`.
        - `remembering`: Ranks candidate thought nodes via HITS hub+authority scores over the
          `PROJECTS` + `SAME_AS` graph, then filters/combines with embedding similarity.
        - `association`: Performs a deterministic seeded random walk over the authorized subgraph
          and ranks visited thought nodes by walk frequency + embedding similarity.
        """
        if strategy == "none":
            return ()

        authorized_scopes = self._kernel.tenant_scope_guard.resolve_authorized_tenant_scopes(
            requesting_tenant_id=requesting_tenant_id,
            requested_tenant_ids=(requesting_tenant_id, *combine_with_tenants),
            current_time=current_time,
        )

        # Verify every requested tenant scope against the capability token in Ring 0
        for scope_tid in sorted(authorized_scopes):
            self._kernel.execute_tool_call(
                ToolCallRequest(
                    tool_name="telos:read",
                    target_tenant_id=scope_tid,
                ),
                token=token,
                agent_id=agent_id,
                current_time=current_time,
            )

        # Filter eligible content-identified nodes within `authorized_scopes`
        eligible_nodes: Dict[str, ProjNode] = {}
        for nid, node in self._nodes.items():
            if node.owner_tenant_id not in authorized_scopes:
                continue
            if not node.content_identity or not node.text or node.role in CONTROL_ROLES:
                continue
            if not include_untrusted and node.taint_class == InformationClass.UNTRUSTED:
                continue
            eligible_nodes[nid] = node

        if not eligible_nodes:
            return ()

        if strategy == "remembering":
            graph_scores = self._compute_hits_scores(eligible_nodes)
            prov_rel = "REMEMBERED"
        elif strategy == "association":
            graph_scores = self._compute_random_walk_scores(eligible_nodes, query_text=query_text)
            prov_rel = "ASSOCIATED"
        else:
            raise TenantScopeViolationError(
                f"Unsupported Telos retrieval strategy '{strategy}'.",
                vector_id="T.1",
                component_id="telos_metro_store",
            )

        query_vec = self.compute_embedding(query_text)
        candidates: List[RetrievedTelosMemory] = []
        for nid, node in eligible_nodes.items():
            node_vec = self.compute_embedding(node.text)
            sim = self.cosine_similarity(query_vec, node_vec)
            if sim < similarity_threshold:
                continue
            g_score = graph_scores.get(nid, 0.1)
            combined = round(0.5 * g_score + 0.5 * max(0.0, sim), 6)
            candidates.append(
                RetrievedTelosMemory(
                    node_id=nid,
                    owner_tenant_id=node.owner_tenant_id,
                    role=node.role,
                    text=node.text,
                    graph_score=round(g_score, 6),
                    similarity_score=round(sim, 6),
                    combined_score=combined,
                    provenance_relation=prov_rel,
                )
            )

        candidates.sort(key=lambda m: (m.combined_score, m.similarity_score, m.node_id), reverse=True)
        return tuple(candidates[:top_k])

    def _compute_hits_scores(self, eligible_nodes: Mapping[str, ProjNode]) -> Dict[str, float]:
        """Compute normalized HITS (Hyperlink-Induced Topic Search) authority + hub scores."""
        node_ids = sorted(eligible_nodes.keys())
        auth: Dict[str, float] = {nid: 1.0 for nid in node_ids}
        hub: Dict[str, float] = {nid: 1.0 for nid in node_ids}

        adj_out: Dict[str, List[str]] = {nid: [] for nid in node_ids}
        adj_in: Dict[str, List[str]] = {nid: [] for nid in node_ids}

        # Map stub IDs via SAME_AS to their underlying content node IDs
        same_as_map: Dict[str, str] = {src: dst for src, dst in self._same_as}

        for edge in self._edges:
            resolved_src = same_as_map.get(edge.src, edge.src)
            resolved_dst = same_as_map.get(edge.dst, edge.dst)
            if resolved_src in eligible_nodes and resolved_dst in eligible_nodes:
                adj_out[resolved_src].append(resolved_dst)
                adj_in[resolved_dst].append(resolved_src)

        for _ in range(10):
            new_auth = {
                nid: sum(hub[p] for p in adj_in[nid]) + 1.0
                for nid in node_ids
            }
            norm_a = math.sqrt(sum(v * v for v in new_auth.values())) or 1.0
            auth = {k: v / norm_a for k, v in new_auth.items()}

            new_hub = {
                nid: sum(auth[c] for c in adj_out[nid]) + 1.0
                for nid in node_ids
            }
            norm_h = math.sqrt(sum(v * v for v in new_hub.values())) or 1.0
            hub = {k: v / norm_h for k, v in new_hub.items()}

        return {nid: 0.5 * (auth[nid] + hub[nid]) for nid in node_ids}

    def _compute_random_walk_scores(
        self,
        eligible_nodes: Mapping[str, ProjNode],
        *,
        query_text: str,
    ) -> Dict[str, float]:
        """Compute deterministic seeded random-walk visitation scores across `eligible_nodes`."""
        node_ids = sorted(eligible_nodes.keys())
        if not node_ids:
            return {}
        seed_int = int(hashlib.sha256(query_text.encode("utf-8")).hexdigest()[:8], 16)
        rng = random.Random(seed_int)

        same_as_map: Dict[str, str] = {src: dst for src, dst in self._same_as}
        neighbors: Dict[str, List[str]] = {nid: [] for nid in node_ids}
        for edge in self._edges:
            u = same_as_map.get(edge.src, edge.src)
            v = same_as_map.get(edge.dst, edge.dst)
            if u in eligible_nodes and v in eligible_nodes:
                neighbors[u].append(v)
                neighbors[v].append(u)

        counts: Dict[str, int] = {nid: 1 for nid in node_ids}
        curr = rng.choice(node_ids)
        for _ in range(min(50, len(node_ids) * 6)):
            counts[curr] += 1
            nbrs = neighbors[curr]
            curr = rng.choice(nbrs) if nbrs else rng.choice(node_ids)

        max_c = max(counts.values()) or 1
        return {nid: counts[nid] / max_c for nid in node_ids}

    @staticmethod
    def build_parameterized_cypher_for_ride(ride: TelosRide) -> List[Tuple[str, Dict[str, Any]]]:
        """Generate parameterized Neo4j 5.26 Cypher statements to persist `ride` safely.

        Never interpolates user strings or tenant IDs into the Cypher query text; all values
        are bound via `$params` dictionaries to defeat Cypher injection by construction.
        """
        statements: List[Tuple[str, Dict[str, Any]]] = []

        # 1. Merge shared Metro Stations
        statements.append(
            (
                "UNWIND $stations AS sid MERGE (:TelosStation {id: sid})",
                {"stations": list(STATION_IDS)},
            )
        )

        # 2. Merge the Ride scoped to `owner_tenant_id`
        statements.append(
            (
                "MERGE (r:TelosRide {id: $ride_id}) "
                "SET r.run_id = $run_id, r.item_id = $item_id, "
                "r.owner_tenant_id = $owner_tenant_id, r.persona_id = $persona_id, "
                "r.timestamp = $timestamp",
                {
                    "item_id": ride.item_id,
                    "owner_tenant_id": ride.owner_tenant_id,
                    "persona_id": ride.persona_id,
                    "ride_id": ride.id,
                    "run_id": ride.run_id,
                    "timestamp": ride.timestamp,
                },
            )
        )

        # 3. Merge Visits and inner ProjNodes
        for visit in ride.visits:
            statements.append(
                (
                    "MATCH (r:TelosRide {id: $ride_id}), (s:TelosStation {id: $station_id}) "
                    "MERGE (v:TelosVisit {id: $visit_id}) "
                    "SET v.owner_tenant_id = $owner_tenant_id, v.timestamp = $timestamp, "
                    "v.round_index = $round_index, v.action = $action, v.poles = $poles "
                    "MERGE (r)-[:HAS_VISIT]->(v) "
                    "MERGE (v)-[:AT]->(s)",
                    {
                        "action": visit.action or "",
                        "owner_tenant_id": visit.owner_tenant_id,
                        "poles": list(visit.poles),
                        "ride_id": ride.id,
                        "round_index": visit.round_index,
                        "station_id": visit.station_id,
                        "timestamp": visit.timestamp,
                        "visit_id": visit.id,
                    },
                )
            )
            if visit.graph is not None:
                for node in visit.graph.nodes:
                    statements.append(
                        (
                            "MATCH (v:TelosVisit {id: $visit_id}) "
                            "MERGE (n:ProjNode {id: $node_id}) "
                            "SET n.owner_tenant_id = $owner_tenant_id, n.role = $role, "
                            "n.text = $text, n.text_sha256 = $text_sha256, "
                            "n.content_identity = $content_identity, n.model = $model "
                            "MERGE (v)-[:HAS_NODE {placement_id: $placement_id}]->(n)",
                            {
                                "content_identity": node.content_identity,
                                "model": node.model,
                                "node_id": node.id,
                                "owner_tenant_id": node.owner_tenant_id,
                                "placement_id": node.placement_id,
                                "role": node.role,
                                "text": node.text,
                                "text_sha256": node.text_sha256,
                                "visit_id": visit.id,
                            },
                        )
                    )
        return statements

    def erase_tenant_rides(self, tenant_id: str) -> int:
        """GDPR Art. 17 Right-to-Erasure: purge all `TelosRide`s and `ProjNode`s owned by `tenant_id`."""
        valid_id = self._kernel.tenant_scope_guard.validate_tenant_id(tenant_id)
        removed_rides = [rid for rid, r in self._rides.items() if r.owner_tenant_id == valid_id]
        for rid in removed_rides:
            del self._rides[rid]

        removed_nodes = {nid for nid, n in self._nodes.items() if n.owner_tenant_id == valid_id}
        for nid in removed_nodes:
            del self._nodes[nid]

        self._edges = [
            e for e in self._edges if e.src not in removed_nodes and e.dst not in removed_nodes
        ]
        self._same_as = [
            (s, d) for s, d in self._same_as if s not in removed_nodes and d not in removed_nodes
        ]
        return len(removed_rides)

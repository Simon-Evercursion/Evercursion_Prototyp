"""Closed-Loop Co-Recursion Orchestrator (`src/evercursion/corecursion/orchestrator.py`).

Unites all 6 architectural layers of Evercursion into one cohesive execution pipeline:
1. **Zero-Interface Protocol & Provenance (Layer 2 & 6):**
   Accepts an `EvercursionEnvelope` (or raw MIME email via `EmailChannelAdapter`), resolves
   the Philosopher Persona (`Gotthard014`, `Georg014`, `Heinz014`), and applies verified
   user directives (`@mode:hegel`, `@mode:guenther`, `@model:...`, `@share:+B19`, `@attach:md`,
   `@subscribe:https://...`).
2. **Ring-0 Capability Issuance & Tenant Vault Storage (Layer 6 & 3):**
   Issues a strictly scoped `CapabilityToken` for `verified_tenant_id` (plus any federated
   tenants authorized in `TenantScopeGuard`), stores inbound attachments in `TenantVault`,
   and handles newsletter quarantine if `information_class == InformationClass.UNTRUSTED`.
3. **Telos-Line Memory Retrieval (Layer 3 & 5):**
   Retrieves relevant prior thoughts from `TelosMetroStore` using `remembering` (HITS) or
   `association` (Random Walk).
4. **PolyRouter Pre-Gate & Co-Recursive Reflection (Layer 1 & 2):**
   Generates initial `C0`, runs the three-contexture `PolyRouter` diagnosis (`W/F, A/F, W/R`),
   and dispatches either to `GuentherReflexionEngine` (O/S/B Sierpinski triangle) or
   `HegelDanceEngine` (Being/Essence/Concept gasket + Negation Dance).
5. **Telos-Line Ride Persistence & Friendly Persona Reply:**
   Persists the complete `TelosRide` (`input -> c0 -> diagnose -> reflection -> stop`) into
   `TelosMetroStore` and composes a warm, human-friendly reply email (plus optional generated
   attachment) signed by the active Philosopher Persona.
"""

from __future__ import annotations

import datetime
import json
import secrets
from dataclasses import dataclass
from typing import List, Optional, Tuple

from evercursion.corecursion.guenther_engine import GuentherReflexionEngine
from evercursion.corecursion.hegel_dance_engine import HegelDanceEngine
from evercursion.corecursion.router import (
    ACTION_SKIP,
    ACTION_STOP_3,
    PolyRouter,
    SurplusDecision,
    SurplusTriple,
)
from evercursion.models.gateway import ModelGateway
from evercursion.personas.registry import PersonaConfiguration, PersonaRegistry
from evercursion.protocol.channels.email_adapter import (
    EmailChannelAdapter,
    OutboundEmailPackage,
)
from evercursion.protocol.envelope import AttachmentPayload, EvercursionEnvelope
from evercursion.security.capability_token import InformationClass
from evercursion.security.component import ComponentSecurityAssessment, SecureComponent
from evercursion.security.security_kernel import SecurityKernel, ToolCallRequest
from evercursion.storage.telos_store import (
    STATION_C0,
    STATION_DANCE,
    STATION_DEEPER_BEING,
    STATION_DEEPER_CONCEPT,
    STATION_DEEPER_ESSENCE,
    STATION_DIAGNOSE,
    STATION_GUENTHER_OSB,
    STATION_INPUT,
    STATION_STOP_WWA,
    ProjEdge,
    ProjGraph,
    RetrievedTelosMemory,
    TelosMetroStore,
    TelosRide,
    TelosVisit,
)
from evercursion.storage.tenant_vault import TenantVault


@dataclass(frozen=True, slots=True)
class OrchestrationResult:
    """Immutable result of processing an `EvercursionEnvelope` through the Co-Recursion core."""

    inbound_envelope: EvercursionEnvelope
    active_persona: PersonaConfiguration
    c0_text: str
    c0_triple: Optional[SurplusTriple]
    decision: Optional[SurplusDecision]
    final_answer_text: str
    friendly_reply_body: str
    telos_ride: TelosRide
    retrieved_memories: Tuple[RetrievedTelosMemory, ...]
    outbound_email: Optional[OutboundEmailPackage] = None
    subscribed_newsletter_host: Optional[str] = None


class CoRecursionOrchestrator(SecureComponent):
    """Master Ring-2 orchestrator connecting the Zero-Interface protocol to the 6 Co-Recursion layers."""

    def __init__(
        self,
        *,
        kernel: SecurityKernel,
        persona_registry: Optional[PersonaRegistry] = None,
        model_gateway: Optional[ModelGateway] = None,
        tenant_vault: Optional[TenantVault] = None,
        telos_store: Optional[TelosMetroStore] = None,
        email_adapter: Optional[EmailChannelAdapter] = None,
    ) -> None:
        self._kernel: SecurityKernel = kernel
        self._persona_registry: PersonaRegistry = persona_registry or PersonaRegistry()
        self._model_gateway: ModelGateway = model_gateway or ModelGateway(
            credential_guard=self._kernel.credential_guard
        )
        self._router: PolyRouter = PolyRouter(model_gateway=self._model_gateway)
        self._guenther_engine: GuentherReflexionEngine = GuentherReflexionEngine(
            model_gateway=self._model_gateway
        )
        self._hegel_engine: HegelDanceEngine = HegelDanceEngine(
            model_gateway=self._model_gateway,
            router=self._router,
        )
        self._tenant_vault: TenantVault = tenant_vault or TenantVault(kernel=self._kernel)
        self._telos_store: TelosMetroStore = telos_store or TelosMetroStore(kernel=self._kernel)
        self._email_adapter: EmailChannelAdapter = email_adapter or EmailChannelAdapter(
            provenance_guard=self._kernel.email_provenance_guard,
            archive_guard=self._kernel.archive_guard,
            credential_guard=self._kernel.credential_guard,
            network_guard=self._kernel.network_guard,
            expected_domain=self._persona_registry.email_domain,
        )

    @classmethod
    def security_assessment(cls) -> ComponentSecurityAssessment:
        return ComponentSecurityAssessment(
            component_id="corecursion_orchestrator",
            title="Closed-Loop 6-Layer Co-Recursion Orchestrator",
            ring_level=2,
            source_path="src/evercursion/corecursion/orchestrator.py",
            security_test_path="tests/security/test_sec_corecursion_orchestrator.py",
            threat_vectors=("A.1", "C.2", "D.2", "F.1", "F.2", "T.1", "T.2"),
            summary=(
                "Coordinates the complete Zero-Interface lifecycle: resolves philosopher personas "
                "(`Gotthard014`, `Georg014`, `Heinz014`), issues tenant-scoped Ring-0 capability "
                "tokens, stores attachments in `TenantVault`, retrieves HITS/RandomWalk memories "
                "from `TelosMetroStore`, runs `PolyRouter` + Günther/Hegel reflection, persists "
                "the `TelosRide`, and composes friendly persona email replies."
            ),
            enforced_invariants=(
                "Quarantines `UNTRUSTED` inbound newsletters: summarizes and records them with `InformationClass.UNTRUSTED` taint without executing outbound replies, directives, or memory pollution.",
                "Issues a fresh, time-bounded, tenant-scoped `CapabilityToken` for every envelope before accessing `TenantVault` or `TelosMetroStore`.",
                "Mediates all `@subscribe:` newsletter URLs through `SecurityKernel` (`email:subscribe_newsletter` + `NetworkGuard`).",
            ),
            residual_risks=(
                "Cross-user Telos combination requires a pre-authorized `TelosFederationGrant` in `TenantScopeGuard`.",
            ),
            corecursion_layer="Layers 1–6: Unified Co-Recursion Core Engine",
            upstream_origin="Evercursion Core / ActiveSecHarness / telosLines / polyreflexion",
        )

    @property
    def kernel(self) -> SecurityKernel:
        return self._kernel

    @property
    def persona_registry(self) -> PersonaRegistry:
        return self._persona_registry

    @property
    def tenant_vault(self) -> TenantVault:
        return self._tenant_vault

    @property
    def telos_store(self) -> TelosMetroStore:
        return self._telos_store

    @property
    def email_adapter(self) -> EmailChannelAdapter:
        return self._email_adapter

    def process_raw_email(self, raw_mime: bytes | str) -> OrchestrationResult:
        """Parse a raw RFC 5322 MIME email and execute the full Co-Recursion pipeline."""
        inbound = self._email_adapter.parse_raw_mime_email(raw_mime)
        return self.process_envelope(inbound)

    def process_envelope(self, envelope: EvercursionEnvelope) -> OrchestrationResult:
        """Process a normalized `EvercursionEnvelope` and produce a Co-Recursive reply."""
        tenant_id = envelope.verified_tenant_id
        directives = envelope.directives

        # 1. Resolve base persona from address, then apply any directive switches (e.g. Gotthard -> Georg)
        base_persona = self._persona_registry.get_by_id(envelope.persona_address.persona_id)
        if directives.switch_persona_name:
            base_persona = self._persona_registry.resolve_by_philosopher_or_mode(
                directives.switch_persona_name,
                fallback_version=base_persona.version_code,
            )
        active_persona = base_persona.with_overrides(
            reasoning_mode=directives.reasoning_mode_override,
            engine_model=directives.model_override,
            telos_strategy=directives.memory_strategy_override,
        )

        agent_id = f"persona_{active_persona.persona_id.lower()}_{tenant_id.lower()}"
        now_iso = datetime.datetime.fromtimestamp(
            envelope.timestamp_utc, tz=datetime.timezone.utc
        ).isoformat()

        # 2. If envelope is UNTRUSTED (e.g. inbound newsletter), digest in quarantine mode
        if envelope.information_class == InformationClass.UNTRUSTED:
            return self._handle_untrusted_newsletter(
                envelope=envelope,
                active_persona=active_persona,
                agent_id=agent_id,
                now_iso=now_iso,
            )

        # 3. Issue Ring-0 tenant-scoped capability token (including any federated tenants)
        allowed_tools = frozenset(
            {
                "fs:read",
                "fs:write",
                "archive:extract",
                "telos:read",
                "telos:write",
                "email:reply_owner",
                "email:subscribe_newsletter",
            }
        )
        net_dests: frozenset[str] = frozenset()
        if directives.subscribe_newsletter_url:
            ep = self._email_adapter.validate_newsletter_subscription(
                persona_address=envelope.persona_address,
                subscription_url=directives.subscribe_newsletter_url,
            )
            net_dests = frozenset({ep.hostname})

        token = self._kernel.issue_tenant_scoped_token(
            agent_id=agent_id,
            tenant_id=tenant_id,
            extra_tenants=directives.combine_telos_tenants,
            task_purpose=f"Process envelope {envelope.envelope_id}",
            allowed_tools=allowed_tools,
            network_destinations=net_dests,
            max_information_class=InformationClass.TRUSTED,
        )

        # 4. Store inbound message & any attachments inside the user's isolated GDPR TenantVault
        self._tenant_vault.write_text_file(
            tenant_id=tenant_id,
            category="inbox",
            filename=f"{envelope.envelope_id}.txt",
            content=f"Subject: {envelope.subject}\nFrom: {envelope.sender_address}\n\n{envelope.body_plain}",
            token=token,
            agent_id=agent_id,
        )
        attachment_summaries: List[str] = []
        for att in envelope.attachments:
            self._tenant_vault.store_attachment(
                tenant_id=tenant_id,
                attachment=att,
                token=token,
                agent_id=agent_id,
            )
            preview = att.raw_bytes.decode("utf-8", errors="replace")[:500]
            attachment_summaries.append(f"[Attachment '{att.filename}']: {preview}")

        subscribed_host: Optional[str] = None
        if directives.subscribe_newsletter_url:
            net_dest = next(iter(net_dests))
            self._kernel.execute_tool_call(
                ToolCallRequest(
                    tool_name="email:subscribe_newsletter",
                    network_destination=net_dest,
                    arguments={"url": directives.subscribe_newsletter_url},
                ),
                token=token,
                agent_id=agent_id,
                information_class=InformationClass.TRUSTED,
            )
            subscribed_host = net_dest

        # 5. Retrieve prior Telos-Line memories (across tenant + any authorized federated peers)
        memories = self._telos_store.retrieve_memory(
            requesting_tenant_id=tenant_id,
            query_text=f"{envelope.subject}\n{envelope.body_plain}",
            strategy=active_persona.telos_learning_strategy,
            combine_with_tenants=directives.combine_telos_tenants,
            token=token,
            agent_id=agent_id,
        )

        full_question = envelope.body_plain
        if attachment_summaries:
            full_question += "\n\nAttached User Files:\n" + "\n".join(attachment_summaries)

        # 6. Initial C0 generation + Layer 2 PolyRouter 3-contexture diagnosis
        c0_gen = self._model_gateway.generate(
            role="answerer",
            model=active_persona.default_engine_model,
            prompt=f"[C0_INITIAL]\nSubject: {envelope.subject}\n{full_question}",
        )
        c0_triple = self._router.diagnose_answer(
            question=full_question,
            candidate_answer=c0_gen.text,
            judge_model=active_persona.default_judge_model,
        )
        decision = self._router.decide(
            c0_triple,
            pre_gate_stop_on_loc=active_persona.pre_gate_enabled,
            transfer_too_obvious_wwa=(not active_persona.pre_gate_enabled),
        )

        # 7. Dispatch according to reasoning_mode and PolyRouter decision
        reflection_station = STATION_STOP_WWA
        if decision.action in (ACTION_SKIP, ACTION_STOP_3) and active_persona.reasoning_mode == "poly_router_adaptive":
            final_core_text = c0_gen.text
        elif active_persona.reasoning_mode == "hegel_dance":
            hegel_trace = self._hegel_engine.execute_gasket_and_dance(
                question=full_question,
                prior_c0=c0_gen.text,
                c0_triple=c0_triple,
                decision=decision,
                memories=memories,
                engine_model=active_persona.default_engine_model,
                judge_model=active_persona.default_judge_model,
                base_depth=active_persona.reflexion_depth,
            )
            final_core_text = hegel_trace.final_output
            if hegel_trace.dance_executed:
                reflection_station = STATION_DANCE
            elif decision.target_sphere == "being":
                reflection_station = STATION_DEEPER_BEING
            elif decision.target_sphere == "essence":
                reflection_station = STATION_DEEPER_ESSENCE
            else:
                reflection_station = STATION_DEEPER_CONCEPT
        else:
            guenther_trace = self._guenther_engine.reflect(
                question=full_question,
                prior_c0=c0_gen.text,
                memories=memories,
                model=active_persona.default_engine_model,
                depth=active_persona.reflexion_depth,
            )
            final_core_text = guenther_trace.integrated_synthesis
            reflection_station = STATION_GUENTHER_OSB

        # 8. Build and record the TelosRide in TelosMetroStore
        ride = self._build_telos_ride(
            envelope=envelope,
            active_persona=active_persona,
            now_iso=now_iso,
            c0_text=c0_gen.text,
            c0_triple=c0_triple,
            decision=decision,
            reflection_station=reflection_station,
            final_text=final_core_text,
        )
        self._telos_store.record_ride(
            ride,
            token=token,
            agent_id=agent_id,
            information_class=InformationClass.TRUSTED,
        )

        # 9. Format warm, friendly UX reply + optional generated attachment
        friendly_reply = self._format_friendly_reply(
            active_persona=active_persona,
            core_synthesis=final_core_text,
            c0_triple=c0_triple,
            decision=decision,
            memories=memories,
            subscribed_host=subscribed_host,
        )

        generated_attachments: List[AttachmentPayload] = []
        if directives.request_attachment_format:
            fmt = directives.request_attachment_format
            att_filename = f"{active_persona.philosopher_first_name.lower()}_reflection.{fmt}"
            if fmt == "json":
                att_bytes = json.dumps(
                    {
                        "decision": decision.action,
                        "persona": active_persona.persona_id,
                        "poles": list(c0_triple.as_poles()),
                        "synthesis": final_core_text,
                        "telos_ride_id": ride.id,
                    },
                    indent=2,
                ).encode("utf-8")
                ctype = "application/json"
            else:
                att_bytes = (
                    f"# {active_persona.philosopher_full_name} ({active_persona.persona_id}) — Synthesis Report\n\n"
                    f"- **Subject:** {envelope.subject}\n"
                    f"- **Reasoning Mode:** `{active_persona.reasoning_mode}`\n"
                    f"- **Model:** `{active_persona.default_engine_model}`\n"
                    f"- **PolyJudge Diagnose:** `{c0_triple.compact_token()}` ({decision.reason})\n\n"
                    f"## Reflection Synthesis\n\n{final_core_text}\n"
                ).encode("utf-8")
                ctype = "text/markdown" if fmt == "md" else "text/plain"
            generated_attachments.append(
                AttachmentPayload(
                    filename=att_filename,
                    content_type=ctype,
                    raw_bytes=att_bytes,
                )
            )

        self._kernel.execute_tool_call(
            ToolCallRequest(
                tool_name="email:reply_owner",
                target_tenant_id=tenant_id,
                arguments={
                    "body": friendly_reply,
                    "recipient": envelope.sender_address,
                },
            ),
            token=token,
            agent_id=agent_id,
            information_class=InformationClass.TRUSTED,
        )

        self._tenant_vault.write_text_file(
            tenant_id=tenant_id,
            category="outbox",
            filename=f"reply_{envelope.envelope_id}.txt",
            content=friendly_reply,
            token=token,
            agent_id=agent_id,
        )

        outbound_pkg = self._email_adapter.compose_outbound_email(
            inbound=envelope,
            reply_body=friendly_reply,
            active_persona_name=active_persona.philosopher_first_name,
            active_version_code=active_persona.version_code,
            generated_attachments=tuple(generated_attachments),
        )

        return OrchestrationResult(
            inbound_envelope=envelope,
            active_persona=active_persona,
            c0_text=c0_gen.text,
            c0_triple=c0_triple,
            decision=decision,
            final_answer_text=final_core_text,
            friendly_reply_body=friendly_reply,
            telos_ride=ride,
            retrieved_memories=memories,
            outbound_email=outbound_pkg,
            subscribed_newsletter_host=subscribed_host,
        )

    def _handle_untrusted_newsletter(
        self,
        *,
        envelope: EvercursionEnvelope,
        active_persona: PersonaConfiguration,
        agent_id: str,
        now_iso: str,
    ) -> OrchestrationResult:
        """Digest an untrusted external newsletter without triggering outbound actions or memory pollution."""
        tenant_id = envelope.verified_tenant_id
        token = self._kernel.issue_tenant_scoped_token(
            agent_id=agent_id,
            tenant_id=tenant_id,
            task_purpose=f"Ingest untrusted newsletter {envelope.envelope_id}",
            allowed_tools=frozenset({"telos:write"}),
            max_information_class=InformationClass.TRUSTED,
        )
        summary_gen = self._model_gateway.generate(
            role="answerer",
            model=active_persona.default_engine_model,
            prompt=f"[NEWSLETTER_QUARANTINED_DIGEST]\nSubject: {envelope.subject}\n{envelope.body_plain}",
        )
        run_id = f"nl_{secrets.token_hex(6)}"
        n_in = TelosMetroStore.create_proj_node(
            placement_id=f"telos:{run_id}:{envelope.envelope_id}:input:input_text",
            owner_tenant_id=tenant_id,
            role="input_text",
            timestamp=now_iso,
            graph_id="newsletter_input",
            model="external_newsletter",
            text=envelope.body_plain,
            taint_class=InformationClass.UNTRUSTED,
        )
        n_out = TelosMetroStore.create_proj_node(
            placement_id=f"telos:{run_id}:{envelope.envelope_id}:c0:output",
            owner_tenant_id=tenant_id,
            role="output",
            timestamp=now_iso,
            graph_id="newsletter_digest",
            model=active_persona.default_engine_model,
            text=summary_gen.text,
            taint_class=InformationClass.UNTRUSTED,
        )
        v_in = TelosVisit(
            id=f"telos:{run_id}:{envelope.envelope_id}:input",
            station_id=STATION_INPUT,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key="input",
            graph=ProjGraph(id=f"telos:{run_id}:in:g", nodes=(n_in,)),
        )
        v_c0 = TelosVisit(
            id=f"telos:{run_id}:{envelope.envelope_id}:c0",
            station_id=STATION_C0,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key="c0",
            graph=ProjGraph(
                id=f"telos:{run_id}:c0:g",
                nodes=(n_out,),
                edges=(ProjEdge(src=n_in.id, rel="PROJECTS", dst=n_out.id),),
            ),
        )
        ride = TelosRide(
            id=f"telos:{run_id}:{envelope.envelope_id}",
            run_id=run_id,
            item_id=envelope.envelope_id,
            owner_tenant_id=tenant_id,
            persona_id=active_persona.persona_id,
            timestamp=now_iso,
            visits=(v_in, v_c0),
            next_visit_ids=(v_in.id, v_c0.id),
        )
        self._telos_store.record_ride(
            ride,
            token=token,
            agent_id=agent_id,
            information_class=InformationClass.TRUSTED,
        )
        return OrchestrationResult(
            inbound_envelope=envelope,
            active_persona=active_persona,
            c0_text=summary_gen.text,
            c0_triple=None,
            decision=None,
            final_answer_text=summary_gen.text,
            friendly_reply_body="[Quarantined newsletter digested; no automatic reply sent to external list.]",
            telos_ride=ride,
            retrieved_memories=(),
            outbound_email=None,
        )

    @staticmethod
    def _build_telos_ride(
        *,
        envelope: EvercursionEnvelope,
        active_persona: PersonaConfiguration,
        now_iso: str,
        c0_text: str,
        c0_triple: SurplusTriple,
        decision: SurplusDecision,
        reflection_station: str,
        final_text: str,
    ) -> TelosRide:
        tenant_id = envelope.verified_tenant_id
        run_id = f"run_{secrets.token_hex(6)}"
        item_id = envelope.envelope_id

        n_input = TelosMetroStore.create_proj_node(
            placement_id=f"telos:{run_id}:{item_id}:input:input_text",
            owner_tenant_id=tenant_id,
            role="input_text",
            timestamp=now_iso,
            graph_id="input",
            model="user",
            text=f"{envelope.subject}\n{envelope.body_plain}".strip(),
        )
        n_c0 = TelosMetroStore.create_proj_node(
            placement_id=f"telos:{run_id}:{item_id}:c0:output",
            owner_tenant_id=tenant_id,
            role="output",
            timestamp=now_iso,
            graph_id="c0",
            model=active_persona.default_engine_model,
            text=c0_text,
        )
        n_action = TelosMetroStore.create_proj_node(
            placement_id=f"telos:{run_id}:{item_id}:diagnose:action",
            owner_tenant_id=tenant_id,
            role="action",
            timestamp=now_iso,
            graph_id="diagnose",
            model=active_persona.default_judge_model,
            text=json.dumps({"action": decision.action, "poles": list(c0_triple.as_poles())}),
        )
        n_final = TelosMetroStore.create_proj_node(
            placement_id=f"telos:{run_id}:{item_id}:{reflection_station}:output",
            owner_tenant_id=tenant_id,
            role="output",
            timestamp=now_iso,
            graph_id=active_persona.reasoning_mode,
            model=active_persona.default_engine_model,
            text=final_text,
        )

        v_input = TelosVisit(
            id=f"telos:{run_id}:{item_id}:input",
            station_id=STATION_INPUT,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key="input",
            graph=ProjGraph(id=f"telos:{run_id}:{item_id}:input:g", nodes=(n_input,)),
        )
        v_c0 = TelosVisit(
            id=f"telos:{run_id}:{item_id}:c0",
            station_id=STATION_C0,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key="c0",
            model=active_persona.default_engine_model,
            graph=ProjGraph(
                id=f"telos:{run_id}:{item_id}:c0:g",
                nodes=(n_c0,),
                edges=(ProjEdge(src=n_input.id, rel="PROJECTS", dst=n_c0.id),),
            ),
        )
        v_diag = TelosVisit(
            id=f"telos:{run_id}:{item_id}:diagnose",
            station_id=STATION_DIAGNOSE,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key="diagnose",
            action=decision.action,
            poles=c0_triple.as_poles(),
            model=active_persona.default_judge_model,
            graph=ProjGraph(
                id=f"telos:{run_id}:{item_id}:diagnose:g",
                nodes=(n_action,),
                edges=(ProjEdge(src=n_c0.id, rel="PROJECTS", dst=n_action.id),),
            ),
        )
        v_refl = TelosVisit(
            id=f"telos:{run_id}:{item_id}:{reflection_station}",
            station_id=reflection_station,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key=reflection_station,
            round_index=1,
            graph_id=active_persona.reasoning_mode,
            model=active_persona.default_engine_model,
            graph=ProjGraph(
                id=f"telos:{run_id}:{item_id}:{reflection_station}:g",
                nodes=(n_final,),
                edges=(ProjEdge(src=n_c0.id, rel="PROJECTS", dst=n_final.id),),
            ),
        )
        v_stop = TelosVisit(
            id=f"telos:{run_id}:{item_id}:stop",
            station_id=STATION_STOP_WWA,
            owner_tenant_id=tenant_id,
            timestamp=now_iso,
            key="stop",
            stop_reason="completed",
        )
        visits = (v_input, v_c0, v_diag, v_refl, v_stop)
        return TelosRide(
            id=f"telos:{run_id}:{item_id}",
            run_id=run_id,
            item_id=item_id,
            owner_tenant_id=tenant_id,
            persona_id=active_persona.persona_id,
            timestamp=now_iso,
            visits=visits,
            next_visit_ids=tuple(v.id for v in visits),
        )

    @staticmethod
    def _format_friendly_reply(
        *,
        active_persona: PersonaConfiguration,
        core_synthesis: str,
        c0_triple: SurplusTriple,
        decision: SurplusDecision,
        memories: Tuple[RetrievedTelosMemory, ...],
        subscribed_host: Optional[str] = None,
    ) -> str:
        """Compose a warm, conversational email body feeling like a helpful friend."""
        mem_note = ""
        if memories:
            owners = sorted({m.owner_tenant_id for m in memories})
            mem_note = (
                f"\n(I also connected this with {len(memories)} earlier thought(s) from our "
                f"Telos-Lines [{', '.join(owners)}].)\n"
            )
        sub_note = ""
        if subscribed_host:
            sub_note = f"\nI have also verified and registered the newsletter subscription at `{subscribed_host}`.\n"

        return (
            f"Hi there,\n\n"
            f"Thank you for writing! I reflected on your message using our "
            f"{active_persona.philosopher_full_name} (`{active_persona.reasoning_mode}`, "
            f"model `{active_persona.default_engine_model}`, diagnose `{c0_triple.compact_token()}`).\n"
            f"{mem_note}{sub_note}\n"
            f"{core_synthesis}\n\n"
            f"Whenever you'd like to explore another angle, switch between Gotthard (Günther) "
            f"and Georg (Hegel Dance), or attach new material, just reply to this email.\n\n"
            f"Warm regards,\n"
            f"{active_persona.philosopher_first_name} (v{active_persona.version_code})"
        )

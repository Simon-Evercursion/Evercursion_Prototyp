# Evercursion Prototype – Co-Recursion Architecture Ledger (`wiki/ARCHITECTURE_LEDGER.md`)

Automatically compiled map of how `evercursionProto` unifies `ActiveSecHarness`, `telosLines`, and `polyreflexion` across the 6 Co-Recursion architectural layers and the Zero-Interface protocol.

---

## Component-to-Layer & Provenance Matrix

| Component | Co-Recursion Layer | Upstream Origin | Ring | Source Path |
| :--- | :--- | :--- | :--- | :--- |
| **[`archive_guard`](components/archive_guard.md)** | Layer 6: Deterministic Authority Harness | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/guards/archive_guard.py`](../src/evercursion/security/guards/archive_guard.py) |
| **[`audit_log`](components/audit_log.md)** | Layer 6: Deterministic Authority Harness | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/audit_log.py`](../src/evercursion/security/audit_log.py) |
| **[`capability_token`](components/capability_token.md)** | Layer 6: Deterministic Authority Harness | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/capability_token.py`](../src/evercursion/security/capability_token.py) |
| **[`corecursion_orchestrator`](components/corecursion_orchestrator.md)** | Layers 1–6: Unified Co-Recursion Core Engine | `Evercursion Core / ActiveSecHarness / telosLines / polyreflexion` | Ring 2 | [`src/evercursion/corecursion/orchestrator.py`](../src/evercursion/corecursion/orchestrator.py) |
| **[`credential_guard`](components/credential_guard.md)** | Layer 6: Deterministic Authority Harness | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/guards/credential_guard.py`](../src/evercursion/security/guards/credential_guard.py) |
| **[`directive_parser`](components/directive_parser.md)** | Layer 2: Zero-Interface Protocol & PolyRouter | `Evercursion Core` | Ring 2 | [`src/evercursion/protocol/directives.py`](../src/evercursion/protocol/directives.py) |
| **[`email_channel_adapter`](components/email_channel_adapter.md)** | Layer 2: Zero-Interface Protocol Adapter | `Evercursion Core / ActiveSecHarness` | Ring 2 | [`src/evercursion/protocol/channels/email_adapter.py`](../src/evercursion/protocol/channels/email_adapter.py) |
| **[`email_provenance_guard`](components/email_provenance_guard.md)** | Layer 6: Deterministic Authority Harness | `Evercursion Core / ActiveSecHarness` | Ring 0 | [`src/evercursion/security/guards/email_provenance_guard.py`](../src/evercursion/security/guards/email_provenance_guard.py) |
| **[`guenther_engine`](components/guenther_engine.md)** | Layer 1: Polycontextural Reflection (Gotthard Günther) | `polyreflexion / telosLines` | Ring 2 | [`src/evercursion/corecursion/guenther_engine.py`](../src/evercursion/corecursion/guenther_engine.py) |
| **[`hegel_dance_engine`](components/hegel_dance_engine.md)** | Layer 1: Dialectical Reflection & Negation Dance (G.W.F. Hegel) | `telosLines` | Ring 2 | [`src/evercursion/corecursion/hegel_dance_engine.py`](../src/evercursion/corecursion/hegel_dance_engine.py) |
| **[`model_gateway`](components/model_gateway.md)** | Layer 2 & 6: Model Routing & Deterministic Authority | `ActiveSecHarness / polyreflexion / telosLines` | Ring 0 | [`src/evercursion/models/gateway.py`](../src/evercursion/models/gateway.py) |
| **[`network_guard`](components/network_guard.md)** | Layer 6: Deterministic Authority Harness | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/guards/network_guard.py`](../src/evercursion/security/guards/network_guard.py) |
| **[`persona_registry`](components/persona_registry.md)** | Layer 2: Polycontextural Router & Persona Identity | `Evercursion Core` | Ring 2 | [`src/evercursion/personas/registry.py`](../src/evercursion/personas/registry.py) |
| **[`poly_router`](components/poly_router.md)** | Layer 2: Polycontextural Router | `telosLines / polyreflexion` | Ring 2 | [`src/evercursion/corecursion/router.py`](../src/evercursion/corecursion/router.py) |
| **[`security_kernel`](components/security_kernel.md)** | Layer 6: Deterministic Authority Harness | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/security_kernel.py`](../src/evercursion/security/security_kernel.py) |
| **[`telos_metro_store`](components/telos_metro_store.md)** | Layer 3 & 5: Self-Involving Wisdom Graph & Telos-Lines | `telosLines` | Ring 2 | [`src/evercursion/storage/telos_store.py`](../src/evercursion/storage/telos_store.py) |
| **[`tenant_scope_guard`](components/tenant_scope_guard.md)** | Layer 6: Deterministic Authority Harness | `Evercursion Core / ActiveSecHarness` | Ring 0 | [`src/evercursion/security/guards/tenant_scope_guard.py`](../src/evercursion/security/guards/tenant_scope_guard.py) |
| **[`tenant_vault`](components/tenant_vault.md)** | Layer 3 & 6: Multi-Tenant GDPR Storage & Authority | `Evercursion Core / ActiveSecHarness` | Ring 0 | [`src/evercursion/storage/tenant_vault.py`](../src/evercursion/storage/tenant_vault.py) |
| **[`webhook_server`](components/webhook_server.md)** | Layer 2: Cloud Run & Zero-Interface Ingress | `Evercursion Core` | Ring 2 | [`src/evercursion/app/webhook_server.py`](../src/evercursion/app/webhook_server.py) |
| **[`wiki_manager`](components/wiki_manager.md)** | Layer 6: Deterministic Authority & Living Karpathy Wiki | `ActiveSecHarness` | Ring 0 | [`src/evercursion/security/wiki_manager.py`](../src/evercursion/security/wiki_manager.py) |

# Karpathy Architecture & Security Wiki – Evercursion Prototype (`wiki/INDEX.md`)

Welcome to the **Evercursion Prototype Living Architecture & Security Wiki**.

Following Andrej Karpathy's **LLM Wiki** paradigm, this directory is a **self-verifying, continuously synchronized knowledge graph** compiled directly from `SecureComponent` contracts, `conf/personas/registry.yaml`, static AST safety scans, and adversarial security test runs via `python3 tools/wiki_sync.py`.

---

## 1. Live Ledgers & Catalogs

- **[`wiki/SECURITY_LEDGER.md`](SECURITY_LEDGER.md)** — Live verification matrix of all 20 registered components, Ring levels, AST safety checks, SHA-256 source fingerprints, and adversarial test results.
- **[`wiki/ARCHITECTURE_LEDGER.md`](ARCHITECTURE_LEDGER.md)** — Mapping of components to the 6 Co-Recursion architectural layers and upstream repositories (`ActiveSecHarness`, `telosLines`, `polyreflexion`).
- **[`wiki/personas/CATALOG.md`](personas/CATALOG.md)** — Confirmed Philosopher & Scientist AI configurations (`Gotthard014`, `Georg014`, `Heinz014`, `Emmy014`, `Niklas014`) and email addressing grammar.
- **[`wiki/log.md`](log.md)** — Chronological verification and architecture synchronization log.

---

## 2. Per-Component Architecture & Security Assessments (`wiki/components/`)

- **[`wiki/components/archive_guard.md`](components/archive_guard.md)** — Ring-0 Archive Decompression Bomb & Path Traversal Guard (Ring 0, `ActiveSecHarness`)
- **[`wiki/components/audit_log.md`](components/audit_log.md)** — Ring-0 Hash-Chained, Split-Horizon Encrypted & Sanitized Security Audit Log (Ring 0, `ActiveSecHarness`)
- **[`wiki/components/capability_token.md`](components/capability_token.md)** — Ring-0 Sudo Capability Token, Multi-Tenant Scope & 5-Level IFC Lattice Engine (Ring 0, `ActiveSecHarness`)
- **[`wiki/components/corecursion_orchestrator.md`](components/corecursion_orchestrator.md)** — Closed-Loop 6-Layer Co-Recursion Orchestrator (Ring 2, `Evercursion Core / ActiveSecHarness / telosLines / polyreflexion`)
- **[`wiki/components/credential_guard.md`](components/credential_guard.md)** — Ring-0 Password Entropy, Dictionary Defense & Bidirectional Secret DLP Guard (Ring 0, `ActiveSecHarness`)
- **[`wiki/components/directive_parser.md`](components/directive_parser.md)** — Zero-Interface Protocol Directive Parser & Allowlist Validator (Ring 2, `Evercursion Core`)
- **[`wiki/components/email_channel_adapter.md`](components/email_channel_adapter.md)** — Zero-Interface RFC 5322 Email, Attachment Quarantine & Newsletter Adapter (Ring 2, `Evercursion Core / ActiveSecHarness`)
- **[`wiki/components/email_provenance_guard.md`](components/email_provenance_guard.md)** — Ring-0 Email Authentication (SPF/DKIM/DMARC) & Prompt-Injection Taint Guard (Ring 0, `Evercursion Core / ActiveSecHarness`)
- **[`wiki/components/guenther_engine.md`](components/guenther_engine.md)** — Layer 1A Gotthard Günther Polycontextural O/S/B Sierpinski Engine (Ring 2, `polyreflexion / telosLines`)
- **[`wiki/components/hegel_dance_engine.md`](components/hegel_dance_engine.md)** — Layer 1B Structural Hegelian Gasket & Negation Dance Engine (Ring 2, `telosLines`)
- **[`wiki/components/model_gateway.md`](components/model_gateway.md)** — Ring-0 Hardened Multi-Provider LLM Gateway & Prompt DLP Enforcer (Ring 0, `ActiveSecHarness / polyreflexion / telosLines`)
- **[`wiki/components/network_guard.md`](components/network_guard.md)** — Ring-0 TLS 1.3 Transport & Socket-Pinned Anti-SSRF Network Guard (Ring 0, `ActiveSecHarness`)
- **[`wiki/components/persona_registry.md`](components/persona_registry.md)** — Philosopher Persona Identity & Configuration Registry (Ring 2, `Evercursion Core`)
- **[`wiki/components/poly_router.md`](components/poly_router.md)** — Layer 2 Polycontextural Router & Surplus Diagnose Pre-Gate (W/F, A/F, W/R) (Ring 2, `telosLines / polyreflexion`)
- **[`wiki/components/security_kernel.md`](components/security_kernel.md)** — Ring-0 Security Kernel & Complete Mediation Reference Monitor (Ring 0, `ActiveSecHarness`)
- **[`wiki/components/telos_metro_store.md`](components/telos_metro_store.md)** — Multi-Tenant Neo4j Telos-Lines Metro & GDS Wisdom Graph Store (Ring 2, `telosLines`)
- **[`wiki/components/tenant_scope_guard.md`](components/tenant_scope_guard.md)** — Ring-0 Multi-Tenant GDPR Isolation & Telos-Line Federation Guard (Ring 0, `Evercursion Core / ActiveSecHarness`)
- **[`wiki/components/tenant_vault.md`](components/tenant_vault.md)** — GDPR-Isolated Multi-Tenant Filesystem & Attachment Vault (Ring 0, `Evercursion Core / ActiveSecHarness`)
- **[`wiki/components/webhook_server.md`](components/webhook_server.md)** — Cloud Run & Gmail Pub/Sub Ingress Webhook Handler (Ring 2, `Evercursion Core`)
- **[`wiki/components/wiki_manager.md`](components/wiki_manager.md)** — Ring-0 Karpathy Architecture & Security Wiki Compiler (Ring 0, `ActiveSecHarness`)

# Evercursion Prototype (`evercursionProto`)

**A Protocol-First, Zero-Interface, Co-Recursive AI Platform with Ring-0 Deterministic Security, Philosopher Persona Identities, and Multi-Tenant GDPR Telos-Lines.**

---

## 1. Vision & Architectural Principles

`evercursionProto` unifies Evercursion's foundational research systems into a single, production-ready Python architecture:

1. **Zero-Interface & Protocol-First (`src/evercursion/protocol/`):**
   Instead of binding the AI to a bespoke web frontend, all interactions with users and the external world flow through a universal, transport-agnostic protocol (`EvercursionEnvelope`). In Step 1, communication runs over classic **Email**: a user writes an email to their personal AI configuration, and the AI responds via email—preserving sender identity, cryptographic provenance, timestamps, subject, threading, and attachments. The exact same protocol cleanly extends to Telegram, WhatsApp, Web UIs, and AI-to-AI bots.
2. **Philosopher Persona Configurations (`src/evercursion/personas/`):**
   Every verified system configuration (combining a reasoning architecture such as **Gotthard Günther** `O/S/B` Sierpinski reflection or **Georg Hegel** `Being/Essence/Concept` Negation Dance, specific model tiers, and Telos memory strategies) receives its own clean identity and email address (while the user's `tenant_id` is resolved in Ring 0 from the authenticated `From:` sender address):
   - `Gotthard014@evercursion.ai` — Polycontextural `O/S/B` reflection (`polyreflexion`).
   - `Georg014@evercursion.ai` — Structural Hegelian Gasket with Negation Dance (`telosLines`).
   - `Heinz014@evercursion.ai` — Second-order cybernetic fast/deep adaptive routing (`PolyRouter` pre-gate).
   From a UX perspective, interacting with `Gotthard` or `Georg` feels like writing with a warm, thoughtful, and deeply capable friend.
3. **Ring-0 Deterministic Security (`src/evercursion/security/`):**
   Adapted from **ActiveSecHarness**, intelligence (Ring 2/3) is strictly separated from execution authority (Ring 0). Every file access, archive attachment extraction, Neo4j query, outbound network request, or newsletter subscription is mediated by `SecurityKernel` in `< 1 ms` using chained HMAC-SHA256 `CapabilityToken`s, monotonic attenuation, and a 5-level Information-Flow Control (IFC) taint lattice (`TRUSTED`, `SANITIZED`, `DERIVED`, `UNTRUSTED`, `SENSITIVE`).
4. **GDPR Multi-Tenant Vaults & Federated Telos-Lines (`src/evercursion/storage/`):**
   Every user (`tenant_id`, e.g., `A47`) has a strictly isolated filesystem vault (`TenantVault`) and an isolated Neo4j graph namespace (`TelosMetroStore`). By default, a user's AI accesses only their own data. When multiple users explicitly authorize a `TelosFederationGrant`, their `TelosLines` and wisdom graphs can be combined safely under Ring-0 mediation.
5. **Living Karpathy Architecture & Security Wiki (`wiki/` & `tools/wiki_sync.py`):**
   Every component inherits from `SecureComponent`, declares its `ComponentSecurityAssessment`, passes static AST safety verification (zero unsafe primitives), and is verified against dedicated adversarial security tests (`tests/security/test_sec_*.py`). Running `python3 tools/wiki_sync.py` automatically compiles `wiki/SECURITY_LEDGER.md`, `wiki/ARCHITECTURE_LEDGER.md`, `wiki/personas/CATALOG.md`, and `wiki/components/*.md`.

---

## 2. System Architecture Diagram

```mermaid
flowchart TD
    subgraph Channels [External World & Zero-Interface Channels]
        UserMail["User Email Client"]
        Newsletters["External Newsletters & Web Sources"]
        FutureBots["Future Adapters: Telegram, WhatsApp, Web, AI Bots"]
    end

    subgraph Adapters [Ring 2: Protocol Channel Adapters]
        EmailAdapter["EmailChannelAdapter (MIME / Gmail PubSub / SMTP)"]
    end

    subgraph Ring0 [Ring 0: Immutable Security Kernel & Reference Monitor]
        Kernel["SecurityKernel (Complete Mediation < 1ms)"]
        Cap["CapabilityEngine (HMAC Chains & Attenuation)"]
        Provenance["EmailProvenanceGuard (DKIM/SPF/DMARC & Taint Lattice)"]
        TenantGuard["TenantScopeGuard (Multi-Tenant Path & Cypher Isolation)"]
        Guards["ArchiveGuard / CredentialGuard / NetworkGuard"]
        Audit["HashChainedAuditLog (Split-Horizon Sealed Ledger)"]
    end

    subgraph Core [Ring 2: Co-Recursion Intelligence Core]
        Personas["PersonaRegistry (Gotthard014 / Georg014 / Heinz014)"]
        Router["PolyRouter Pre-Gate (W/F, A/F, W/R Surplus Diagnose)"]
        Guenther["GuentherEngine (O/S/B Sierpinski Triangle)"]
        Hegel["HegelDanceEngine (Being/Essence/Concept + Negation Dance)"]
    end

    subgraph Storage [Ring 0 Mediated Multi-Tenant Storage]
        Vault["TenantVault (Local FS in Dev / GCS in Prod)"]
        Telos["TelosMetroStore (Neo4j 5.26 + GDS HITS & RandomWalk)"]
    end

    UserMail -->|"Email to Gotthard014@evercursion.ai"| EmailAdapter
    Newsletters -->|"Inbound Newsletter (UNTRUSTED Taint)"| EmailAdapter
    EmailAdapter -->|"EvercursionEnvelope"| Kernel
    Kernel --> Cap & Provenance & TenantGuard & Guards & Audit
    Kernel -->|"Verified Envelope + Scoped Token"| Personas
    Personas --> Router
    Router --> Guenther & Hegel
    Guenther & Hegel -->|"Mediated Storage & Memory"| Kernel
    Kernel --> Vault & Telos
```

---

## 3. Quickstart (Offline Verification & Local Dev Stack)

### 3.1 Run Full Test Suite & Karpathy Wiki Sync (Zero API Keys Required)

```bash
# Run all unit, adversarial security, and integration tests:
python3 -m pytest

# Run AST safety scanner, adversarial security suites, and synchronize the Karpathy Wiki:
python3 tools/wiki_sync.py

# Run the full pre-commit verification gate:
python3 tools/pre_commit_gate.py
```

### 3.2 Start the Local Dev Stack (`Neo4j 5.26 + GDS` & `Mailpit`)

```bash
docker compose -f docker-compose.dev.yml up -d
# Neo4j Browser: http://localhost:7474  (Bolt: bolt://localhost:7687)
# Mailpit Web UI: http://localhost:8025 (SMTP: localhost:1025)
```

---

## 4. Repository Map

| Path | Role |
| :--- | :--- |
| **[`AGENTS.md`](AGENTS.md)** | Mandatory engineering, OOP, security, testing, Karpathy Wiki, and Git rules. |
| **[`conf/personas/registry.yaml`](conf/personas/registry.yaml)** | Confirmed philosopher AI persona definitions (`Gotthard014`, `Georg014`, `Heinz014`, `Emmy014`, `Niklas014`). |
| **[`src/evercursion/security/`](src/evercursion/security/)** | Ring-0 `SecurityKernel`, `CapabilityEngine`, `HashChainedAuditLog`, `ArchiveGuard`, `CredentialGuard`, `NetworkGuard`, `TenantScopeGuard`, `EmailProvenanceGuard`, and `WikiManager`. |
| **[`src/evercursion/protocol/`](src/evercursion/protocol/)** | Zero-Interface `EvercursionEnvelope`, `PersonaAddress` parser, `ProtocolDirectives`, and `EmailChannelAdapter`. |
| **[`src/evercursion/storage/`](src/evercursion/storage/)** | GDPR-isolated `TenantVault` and multi-tenant `TelosMetroStore` (Neo4j stations, rides, SHA-256 projections, HITS/RandomWalk memory, and cross-user federation). |
| **[`src/evercursion/corecursion/`](src/evercursion/corecursion/)** | `PolyRouter` (`W/F, A/F, W/R` diagnose pre-gate), `GuentherEngine` (`O/S/B`), `HegelDanceEngine` (`Being/Essence/Concept` + Negation Dance), and `CoRecursionOrchestrator`. |
| **[`wiki/INDEX.md`](wiki/INDEX.md)** | Living Karpathy Architecture & Security Wiki root. |
| **[`docs/03_gcp_and_workspace_setup.md`](docs/03_gcp_and_workspace_setup.md)** | Complete guide for Google Workspace `@evercursion.ai` Catch-All routing, Gmail API + Cloud Pub/Sub, Cloud Run, GCS, and Neo4j setup. |

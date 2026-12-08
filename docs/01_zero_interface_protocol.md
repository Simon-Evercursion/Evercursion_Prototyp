# 01 – Zero-Interface Protocol & Philosopher Persona Architecture

This document specifies the **Zero-Interface, Protocol-First** design of `evercursionProto`.

---

## 1. Why Zero-Interface?

Conventional AI wrappers build a web frontend first and hard-wire their reasoning logic to HTTP/WebSocket session states. That approach prevents the AI from acting as an autonomous participant in the world and forces every new communication channel into a rewrite.

In **Evercursion**, the communication protocol (`EvercursionEnvelope`) is the primary boundary:
1. **Human-to-AI Interaction:** A user writes an email to their chosen AI configuration (`Gotthard014@evercursion.ai`). Ring-0 `EmailProvenanceGuard` resolves the user's `tenant_id` directly from the authenticated `From:` sender address (`SPF` / `DKIM` / `DMARC`), and the AI replies via email—feeling like a warm, thoughtful, and deeply capable friend.
2. **AI-to-World Interaction:** Because the AI has a real, verifiable address and mediated outbound capabilities, it can subscribe to newsletters (`@subscribe:https://...`), digest incoming newsletters under `UNTRUSTED` taint quarantine, and exchange structured artifacts.
3. **Platform-Agnostic Extensibility:** Every channel adapter (`EmailChannelAdapter` today; Telegram, WhatsApp, Web UI, and AI-to-AI Bot adapters next) implements `ChannelAdapter` (`src/evercursion/protocol/channels/base.py`) and translates native platform payloads into `EvercursionEnvelope`.

---

## 2. Philosopher Persona Addressing Grammar

Every confirmed system configuration in `conf/personas/registry.yaml` receives a deterministic email identity:

```text
<PhilosopherFirstName><Version3Digits>@evercursion.ai
```

| Field | Example | Meaning |
| :--- | :--- | :--- |
| `<PhilosopherFirstName>` | `Gotthard`, `Georg`, `Heinz`, `Emmy`, `Niklas` | Selects the philosopher archetype and reasoning architecture. |
| `<Version3Digits>` | `014` | Selects the immutable, benchmark-verified configuration version in `conf/personas/registry.yaml`. |

> **Security Design Invariant (No Tenant ID in `To:` Address):** User/tenant identifiers (e.g., `A47` or `B19`) are **never** embedded in the recipient persona email address (`Gotthard014@evercursion.ai`). Embedding tenant IDs in `To:` would allow external senders to guess or tamper with tenant routing. Instead, Ring-0 `EmailProvenanceGuard` resolves `tenant_id` deterministically from the cryptographically verified `From:` sender address (`SPF` / `DKIM` / `DMARC`) and maps the message to the user's isolated `TenantVault` and Neo4j `TelosMetroStore` namespace.

### Confirmed Philosopher Archetypes (`v014`)
- **`Gotthard014` (Gotthard Günther):** Polycontextural `O/S/B` (Objective, Subjective, Conceptual) Sierpinski triangle reflection with `PolyJudge` meta-steering and HITS `remembering` Telos memory.
- **`Georg014` (G.W.F. Hegel):** Structural Hegelian `Being / Essence / Concept` gasket with the **Negation Dance** (`wider` counter-considerations and sibling tournament).
- **`Heinz014` (Heinz von Foerster):** Second-order cybernetic `PolyRouter` pre-gate ($I^{\mathrm{loc}}$ fast path vs. $I^{\mathrm{inc}}$ deep path) with associative random-walk Telos memory.
- **`Emmy014` (Emmy Noether):** Depth-2 formal and scientific invariant-checking configuration.
- **`Niklas014` (Niklas Luhmann):** Zettelkasten synthesis configuration optimized for newsletter digestion and long-term cross-thought association.

---

## 3. Zero-Interface Steering Directives (`ProtocolDirectives`)

Authenticated users (`TRUSTED_OWNER`) can steer their AI either in natural language or via inline tags in the email subject/body:

| Directive | Inline Tag Example | Natural-Language Example | Effect |
| :--- | :--- | :--- | :--- |
| **Switch Reasoning / Persona** | `@mode:hegel` or `@persona:georg` | *"Bitte wechsle zu Hegel"* / *"Switch to Günther"* | Switches between `Gotthard014` (Günther O/S/B) and `Georg014` (Hegel Dance). |
| **Select Model** | `@model:qwen3.6-flash` or `@model:gpt-5.4` | — | Overrides the engine model within `ALLOWED_MODEL_SLUGS`. |
| **Select Telos Memory** | `@memory:remembering` or `@memory:association` | — | Selects HITS (`remembering`), Random Walk (`association`), or `none`. |
| **Combine Telos-Lines** | `@share:+B19` | — | Combines Telos-Line memory retrieval with tenant `B19` (requires a valid Ring-0 `TelosFederationGrant`). |
| **Request Attachment** | `@attach:md` or `@attach:json` | *"Sende mir die Analyse als Anhang"* | Generates and attaches a structured `.md`, `.txt`, or `.json` report to the reply email. |
| **Subscribe Newsletter** | `@subscribe:https://evercursion.ai/news` | — | Validates the URL via Ring-0 `NetworkGuard` (TLS 1.3 + Anti-SSRF) and registers the subscription. |

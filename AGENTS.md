# Evercursion Prototype – Engineering, Security, Protocol & Wiki Standards (`AGENTS.md`)

All human contributors and AI coding agents operating in this repository (`evercursionProto`) MUST strictly adhere to these engineering, security, testing, protocol, and documentation rules.

---

## 1. Language Policy: 100% English in Code, Docs, Wiki, and Git

- **All source code** (identifiers, module/class/method docstrings, inline comments, type annotations, exception messages), **all configurations** (`conf/`), **all documentation** (`README.md`, `docs/`, `wiki/`), **all tests** (`tests/`), and **all Git commit messages** MUST be written in clear, precise **English**.
- Every class and method must carry thorough explanatory docstrings and inline comments in English explaining **why** architectural, mathematical, or security decisions are made so that new engineers and AI agents immediately grasp the design invariants.
- Conversational chat with the user may take place in the user's preferred language (German), while every artifact written to the repository or Git history is strictly 100% English.

---

## 2. Core Architectural Paradigm: Protocol-First, Zero-Interface, Ring Security

1. **Zero-Interface & Protocol-First (`src/evercursion/protocol/`):**
   - The Co-Recursion intelligence core never couples directly to a specific UI or transport technology.
   - Every communication event—human-to-AI email, AI-to-human email reply, AI-to-world action (such as newsletter subscription), and future channels (Telegram, WhatsApp, Web UI, AI-to-AI bots)—is normalized into an immutable `EvercursionEnvelope` before crossing into the intelligence engine.
2. **Philosopher Persona Identities (`src/evercursion/personas/`):**
   - Confirmed AI system configurations (specifying reflection strategy such as Gotthard Günther `O/S/B` vs. Georg Hegel `Being/Essence/Concept` Negation Dance, model assignments, and Telos memory strategies) are bound to deterministic identities and email addresses:
     `<PhilosopherFirstName><Version3Digits>@evercursion.ai` (e.g., `Gotthard014@evercursion.ai`, `Georg014@evercursion.ai`, `Heinz014@evercursion.ai`).
   - Tenant identifiers (`tenant_id`, e.g., `A47` or `B19`) are **never** embedded in the recipient persona address (`To:`); instead, Ring-0 `EmailProvenanceGuard` resolves `tenant_id` directly from the authenticated `From:` sender address (`SPF` / `DKIM` / `DMARC`).
   - From a UX perspective, each persona communicates like a thoughtful, warm, and highly capable friend while preserving rigorous epistemic structure underneath.
3. **Ring Security by Construction (`src/evercursion/security/`):**
   - **Ring 0 (Immutable Security Kernel & Reference Monitor):** `SecurityKernel`, `CapabilityEngine`, `HashChainedAuditLog`, `ArchiveGuard`, `CredentialGuard`, `NetworkGuard`, `TenantScopeGuard`, and `EmailProvenanceGuard`. Separates intelligence (which proposes in Ring 2/3) from authority (which mediates every filesystem, Neo4j, network, and email action in Ring 0 in `< 1 ms`).
   - **Ring 1 (Human Sovereignty):** The authenticated human tenant (`TRUSTED_OWNER`) is the sole Root of Trust capable of authorizing cross-tenant Telos-Line federation grants or privileged configuration changes.
   - **Ring 2 / Ring 3 (Orchestrators, Channel Adapters & Reflection Workers):** Execute under cryptographically signed, time-bound, and monotonically attenuated `CapabilityToken` chains.
4. **Multi-Tenant GDPR Isolation & Federated Telos-Lines (`src/evercursion/storage/`):**
   - By default, every user (`tenant_id`, e.g., `A47`) operates inside a strictly isolated filesystem vault (`TenantVault`) and an isolated Neo4j tenant namespace (`TelosMetroStore`).
   - Combining data and `TelosLines` across multiple users (`scope="shared"`) requires an explicit, cryptographically verified `TelosFederationGrant` signed in Ring 0.

---

## 3. Programming Paradigm: Object-Oriented, Pythonic, Safe by Construction

1. **Object-Oriented Architecture (OOP):**
   - Every security guard, kernel verifier, protocol adapter, storage repository, and Co-Recursion subsystem must inherit from `SecureComponent` (`src/evercursion/security/component.py`) and declare its explicit `ComponentSecurityAssessment` metadata.
   - Prefer composition and explicit abstract base classes (`abc.ABC`, `typing.Protocol`) over procedural scripts.
2. **Pythonic & Strictly Typed:**
   - Python 3.11+ / 3.12+ with 100% type annotations on all functions, methods, and attributes (`from __future__ import annotations`).
   - All protocol envelopes, directives, security assessments, and capability caveats must use immutable dataclasses (`@dataclass(frozen=True, slots=True)`).
   - Resource lifecycles (temporary staging directories, database sessions, network connections) must use context managers (`__enter__` / `__exit__`).
3. **Safe by Construction (Zero Unsafe Primitives):**
   - **FORBIDDEN in production code:** `eval()`, `exec()`, `pickle.loads()`, `marshal`, `yaml.load()` (without `SafeLoader`), `subprocess.run(..., shell=True)`, `os.system()`, `os.popen()`, `zipfile.ZipFile.extractall()`, `tarfile.TarFile.extractall()`, or `random` for security/tokens (use `secrets` / `os.urandom`).
   - Always resolve paths canonically via `os.path.realpath()` before checking prefix containment.
   - Fail closed: every security, tenant-scope, or protocol violation must raise a specific subclass of `EvercursionSecurityError` (`src/evercursion/security/exceptions.py`); silent `except Exception: pass` is strictly prohibited.

---

## 4. Mandatory Three-Tier Testing (`tests/`)

1. **Unit Tests (`tests/unit/test_*.py`):**
   - Fast, deterministic, offline unit tests covering protocol parsing, persona resolution, Günther `O/S/B` reflection, Hegel Negation Dance, PolyRouter `W/F-A/F-W/R` pre-gating, and Telos-Line graph projections.
2. **Adversarial Component Security Tests (`tests/security/test_sec_<component_id>.py`):**
   - Every `SecureComponent` MUST have a dedicated adversarial security test suite (`test_sec_*` functions) actively simulating attacks: forged HMAC capability tokens, attenuation bypass, cross-tenant file or Cypher traversal (`TenantScopeGuard`), spoofed/untrusted email prompt injection (`EmailProvenanceGuard`), ZipBombs/Zip-Slip attachments (`ArchiveGuard`), SSRF/metadata theft (`NetworkGuard`), and cleartext secret leakage (`CredentialGuard`).
3. **Integration Tests (`tests/integration/test_int_*.py`):**
   - End-to-end Zero-Interface email roundtrip tests verifying user-to-persona conversations, switching between `Gotthard` (Günther) and `Georg` (Hegel Dance), attachment handling, newsletter ingestion under untrusted taint, and multi-user Telos-Line combination.

---

## 5. Living Karpathy Architecture & Security Wiki (`wiki/` & `tools/wiki_sync.py`)

Following Andrej Karpathy's **LLM Wiki** paradigm, `wiki/` is a persistent, self-verifying knowledge graph compiled automatically from code and test execution:

- **`wiki/INDEX.md`**: Master entry point mapping the Zero-Interface protocol, 6-layer Co-Recursion architecture, security rings, and component pages.
- **`wiki/SECURITY_LEDGER.md`**: Automatically compiled live table of every `SecureComponent`, its ring level, threat vectors mitigated, AST safety status, and real-time adversarial security test pass/fail counts.
- **`wiki/ARCHITECTURE_LEDGER.md`**: Live architectural registry mapping Co-Recursion layers, upstream provenance (`ActiveSecHarness`, `telosLines`, `polyreflexion`, `Multitude`), and protocol versions.
- **`wiki/personas/CATALOG.md`**: Automatically compiled catalog of all confirmed philosopher AI configurations and their email addressing grammar.
- **`wiki/components/<component_id>.md`**: Detailed per-component security and architecture assessment pages.
- **`wiki/log.md`**: Chronological append-only log of verifications and architecture updates.
- **Automation Rule:** Whenever any component, persona, or test is added or modified, you MUST run:
  ```bash
  python3 tools/wiki_sync.py
  ```
  (or `python3 tools/pre_commit_gate.py`) before committing so the Wiki reflects the exact live test and code state.

---

## 6. Git Workflow & Environment Separation (Dev vs. Prod)

- **Environment Isolation:**
  - `dev`: Local Docker Compose stack (`docker-compose.dev.yml` with Neo4j 5.26 + GDS and Mailpit local SMTP/IMAP) and GCP `evercursion-dev` staging environment.
  - `prod`: GCP `evercursion-prod` environment (`Cloud Run` + `Cloud Pub/Sub` + `Google Workspace Catch-All` + `GCS` + `Neo4j`), isolated from development experiments.
- **Atomic Commits with Structured English Messages:**
  - Each commit must encapsulate one cohesive logical unit with passing tests and synchronized `wiki/`.
  - Format:
    ```text
    <type>(<scope>): <concise summary in imperative mood>

    Why:
    - Explain the architectural, mathematical, or security motivation.

    What:
    - Detail the classes, invariants, and methods introduced or modified.

    Security & Verification:
    - Threat Vectors Addressed: [e.g., A.1, B.2, T.1 Tenant Isolation]
    - Tests Verified: [e.g., tests/security/test_sec_tenant_scope_guard.py]
    - Wiki Sync Status: Updated wiki/SECURITY_LEDGER.md and component pages.
    ```
  - Allowed `<type>` values: `feat`, `sec`, `fix`, `refactor`, `docs`, `test`, `chore`, `infra`.

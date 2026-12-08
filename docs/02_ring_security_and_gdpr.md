# 02 – Ring Security, 5-Level IFC Taint Lattice & Multi-Tenant GDPR Isolation

This document specifies the security and data-protection architecture of `evercursionProto`, adapted from `ActiveSecHarness` (`src/evercursion/security/`).

---

## 1. Separation of Intelligence and Authority (The 4-Ring Model)

| Ring | Role | Components | Authority |
| :--- | :--- | :--- | :--- |
| **Ring 0** | **Immutable Security Kernel** | `SecurityKernel`, `CapabilityEngine`, `HashChainedAuditLog`, `ArchiveGuard`, `CredentialGuard`, `NetworkGuard`, `TenantScopeGuard`, `EmailProvenanceGuard`, `WikiManager` | Mediates 100% of filesystem, Neo4j, email, and network operations in `< 1 ms`. Holds all HMAC signing keys. |
| **Ring 1** | **Human Sovereignty** | Authenticated User (`TRUSTED_OWNER`) | Sole Root of Trust for tenant data ownership, GDPR erasure, and issuing `TelosFederationGrant`s. |
| **Ring 2** | **Co-Recursion Core & Adapters** | `CoRecursionOrchestrator`, `PolyRouter`, `GuentherReflexionEngine`, `HegelDanceEngine`, `EmailChannelAdapter`, `TelosMetroStore` | Proposes thoughts and tool calls under time-limited, tenant-scoped `CapabilityToken`s. |
| **Ring 3** | **Sub-Workers** | Attenuated sub-tasks | Strictly narrowed child tokens ($\text{Scope}_{\text{Child}} \subseteq \text{Scope}_{\text{Parent}}$). |

---

## 2. Protecting Against Indirect Prompt Injection via Emails & Newsletters

Because the AI receives both trusted owner emails and untrusted external newsletters (`List-Unsubscribe` / third-party senders), `EmailProvenanceGuard` and `CapabilityEngine` enforce a **5-Level Information-Flow Control (IFC) Lattice**:

\[
\texttt{TRUSTED} \le \texttt{SANITIZED} \le \texttt{DERIVED} \le \texttt{UNTRUSTED}, \quad \text{plus } \texttt{SENSITIVE}
\]

1. **`TRUSTED` (`TRUSTED_OWNER`):** Verified `From:` address matching a registered tenant owner in `EmailProvenanceGuard` (e.g., `alice@evercursion.ai` $\rightarrow$ `A47`, `bob@evercursion.ai` $\rightarrow$ `B19`) with passing `SPF`, `DKIM`, and `DMARC`. Because `tenant_id` is resolved in Ring 0 from the authenticated sender rather than the `To:` recipient address (`Gotthard014@evercursion.ai`), attackers cannot tamper with tenant routing via the recipient header. Grants full access to the tenant's own vault, Telos-Lines, directives, and reply generation.
2. **`SANITIZED` (`FEDERATED_PEER`):** Verified peer user with an active `TelosFederationGrant`. Control directives (`@share:`, `@subscribe:`) are stripped.
3. **`UNTRUSTED` (`EXTERNAL_UNTRUSTED`):** Inbound newsletters or third-party senders.
   - `EmailProvenanceGuard` strips all `@mode:`, `@share:`, `@subscribe:` directives and Trojan Source Unicode.
   - `CoRecursionOrchestrator` digests the newsletter in quarantine mode: it records the summary node with `taint_class=InformationClass.UNTRUSTED` (which is excluded from polluting default `remembering`/`association` retrieval) and **never** sends an automatic outbound reply or triggers external network calls.

---

## 3. GDPR Multi-Tenant Isolation & Federated Telos-Lines

1. **Default Isolation (`scope="user"`):**
   - Filesystem: `TenantVault` confines every user `A47` to `<vault_root>/A47/{inbox,outbox,attachments,documents,exports}/` verified via `os.path.realpath()` and `CapabilityCaveat.path_prefixes`.
   - Neo4j Telos-Lines: `TelosNodeIdentity` scopes content-addressed SHA-256 node IDs by tenant (`telos:text:A47:<sha256>`), preventing cross-tenant deduplication side-channels.
2. **Combining Telos-Lines Across Users (`scope="shared"`):**
   - When User `B19` authorizes sharing with User `A47`, `TenantScopeGuard.issue_federation_grant` signs a `TelosFederationGrant` with the Ring-0 secret.
   - Only while that grant is valid and unrevoked can `A47` pass `@share:+B19` to retrieve combined HITS (`remembering`) and Random-Walk (`association`) memories across `{"A47", "B19"}`.
3. **GDPR Art. 15/20 Export & Art. 17 Right-to-Erasure:**
   - `TenantVault.export_tenant_data("A47")` exports a complete manifest of the tenant's files.
   - `TenantVault.erase_tenant_data("A47")` and `TelosMetroStore.erase_tenant_rides("A47")` deterministically purge all files and graph nodes for `A47` and record a signed erasure receipt in `HashChainedAuditLog`.

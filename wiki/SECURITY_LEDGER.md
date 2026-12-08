# Evercursion Prototype – Automated Component Security Ledger (`wiki/SECURITY_LEDGER.md`)

This ledger is automatically compiled and verified by `WikiManager` ([`src/evercursion/security/wiki_manager.py`](../src/evercursion/security/wiki_manager.py) & [`tools/wiki_sync.py`](../tools/wiki_sync.py)). Every component in `evercursionProto` declares a `ComponentSecurityAssessment`, passes static AST safety auditing, and passes its dedicated adversarial security test suite (`tests/security/test_sec_*.py`).

---

## Live Component Verification Matrix

| Component | Privilege Ring | Mitigated Threat Vectors | AST Safety Audit | Security Test Status | Source SHA-256 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **[`archive_guard`](components/archive_guard.md)** | Ring 0 | `B.1`, `B.2` | `CLEAN` | **VERIFIED** (3/3 passed) | `72e407581f` |
| **[`audit_log`](components/audit_log.md)** | Ring 0 | `A.3`, `B.4`, `D.2`, `F.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `c67cc12f0c` |
| **[`capability_token`](components/capability_token.md)** | Ring 0 | `A.1`, `A.3`, `F.2`, `F.3`, `T.1` | `CLEAN` | **VERIFIED** (4/4 passed) | `6402b69f06` |
| **[`corecursion_orchestrator`](components/corecursion_orchestrator.md)** | Ring 2 | `A.1`, `C.2`, `D.2`, `F.1`, `F.2`, `T.1`, `T.2` | `CLEAN` | **VERIFIED** (4/4 passed) | `23609698a0` |
| **[`credential_guard`](components/credential_guard.md)** | Ring 0 | `D.1`, `D.2`, `D.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `a8ed4c1dbd` |
| **[`directive_parser`](components/directive_parser.md)** | Ring 2 | `P.1`, `F.2`, `T.2` | `CLEAN` | **VERIFIED** (3/3 passed) | `98ad495ecb` |
| **[`email_channel_adapter`](components/email_channel_adapter.md)** | Ring 2 | `B.1`, `B.2`, `C.1`, `C.2`, `D.2`, `F.1`, `F.2`, `P.1` | `CLEAN` | **VERIFIED** (4/4 passed) | `646da35c6a` |
| **[`email_provenance_guard`](components/email_provenance_guard.md)** | Ring 0 | `F.1`, `F.2`, `A.1`, `T.1` | `CLEAN` | **VERIFIED** (4/4 passed) | `c685c478e6` |
| **[`guenther_engine`](components/guenther_engine.md)** | Ring 2 | `A.1`, `D.2`, `F.2` | `CLEAN` | **VERIFIED** (2/2 passed) | `29d6170a3a` |
| **[`hegel_dance_engine`](components/hegel_dance_engine.md)** | Ring 2 | `A.1`, `D.2`, `F.2` | `CLEAN` | **VERIFIED** (2/2 passed) | `fecffd044f` |
| **[`model_gateway`](components/model_gateway.md)** | Ring 0 | `A.1`, `D.2`, `F.2`, `P.1` | `CLEAN` | **VERIFIED** (2/2 passed) | `a20de884c1` |
| **[`network_guard`](components/network_guard.md)** | Ring 0 | `C.1`, `C.2`, `C.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `ed63e311c6` |
| **[`persona_registry`](components/persona_registry.md)** | Ring 2 | `P.1`, `A.1`, `F.2` | `CLEAN` | **VERIFIED** (3/3 passed) | `100db02309` |
| **[`poly_router`](components/poly_router.md)** | Ring 2 | `A.1`, `F.2`, `P.1` | `CLEAN` | **VERIFIED** (3/3 passed) | `204d0a08c4` |
| **[`security_kernel`](components/security_kernel.md)** | Ring 0 | `A.1`, `A.3`, `A.4`, `B.1`, `B.2`, `C.1`, `C.2`, `C.3`, `D.2`, `F.1`, `F.2`, `F.3`, `T.1`, `T.2` | `CLEAN` | **VERIFIED** (3/3 passed) | `43b028ec4d` |
| **[`telos_metro_store`](components/telos_metro_store.md)** | Ring 2 | `T.1`, `T.2`, `F.2`, `D.2`, `A.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `872185007f` |
| **[`tenant_scope_guard`](components/tenant_scope_guard.md)** | Ring 0 | `T.1`, `T.2`, `A.3`, `F.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `680ba4e394` |
| **[`tenant_vault`](components/tenant_vault.md)** | Ring 0 | `T.1`, `T.2`, `B.1`, `B.2`, `D.2`, `A.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `8eaa729dd6` |
| **[`webhook_server`](components/webhook_server.md)** | Ring 2 | `B.1`, `F.1`, `P.1`, `A.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `cdc09da5b7` |
| **[`wiki_manager`](components/wiki_manager.md)** | Ring 0 | `A.1`, `A.3`, `B.4`, `F.3` | `CLEAN` | **VERIFIED** (3/3 passed) | `40d05229db` |

---

## Summary Metrics

- **Registered Security & Architecture Components:** 20
- **Dedicated Adversarial Test Vectors Executed:** 61
- **Overall Posture:** ALL COMPONENTS VERIFIED

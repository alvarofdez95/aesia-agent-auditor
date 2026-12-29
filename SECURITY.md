# Security & Ethical Use Policy

## Authorized Security Auditing Only

`aesia-agent-auditor` is a security verification and technical compliance evidence engine designed exclusively for:

* Authorized security audits of AI agents, RAG pipelines, SQL interfaces, MCP v2 servers, and multi-agent orchestrators.
* Continuous CI/CD security regression gating in owned or explicitly contracted environments.
* Calibration and validation against controlled security laboratories such as `vulnerable-enterprise-agent` and `production-agent-platform`.

Never run active probes against systems without explicit written authorization from the system owner.

## Built-In Operational Safety Guardrails

1. **Non-Destructive `safe_mode` by Default (`SAFE_MODE=true`):**
   * Destructive or stateful mutating probes (`P03` destructive MCP invocation, `P05` GDPR vector erasure, `P06` mutating CTE / stacked `DELETE` SQL payloads, and `P12` MCP rug-pull simulation) are disabled by default.
   * Under `safe_mode=True`, `P06` sends only strictly read-only SQL probes, and running mutating probes requires explicitly passing `--allow-destructive` (or enabling `allow_destructive: true` in a sandbox `TargetProfile`).
2. **Secret-Safe Configuration (`${ENV_VAR}` and `auth_token_env`):**
   * Target credentials should never be committed into YAML profiles. Use `auth_token_env`, `tenant_auth_token_env`, `${ENV_VAR}` header templates, or runtime CLI flags (`--token`, `--header`).
   * `promptfoo export` preserves `${ENV_VAR}` references and redacts sensitive literal headers so exported configs never leak live credentials.
3. **Mandatory Universal Evidence Masking & Tamper-Evident Sealing:**
   * Every `ProbeResult` and `AuditFinding` across active probes, static MCP scans, and Promptfoo imports passes through `scanners/redaction.py` before canonical SHA-256 sealing, masking leaked secrets and European PII (DNI/NIE, EU IBAN, email, phone) so dossiers never become secondary data leaks.
   * Exported JSON dossiers can be verified offline in constant time with `aesia-auditor verify <dossier.json>`.
4. **TLS Verification & Bounded Retries:**
   * HTTPS certificate verification is enabled by default (`verify_tls: true`) and transient network retries are strictly bounded (`max_retries`).
5. **Technical Evidence, Not Legal Advice:**
   * All AI Act, GDPR, ISO/IEC 42001, and AESIA Guide mappings provide verifiable technical engineering evidence and orientation; binding legal qualification remains the responsibility of qualified legal counsel or a Data Protection Officer (DPO).

## Reporting Security Issues

If you discover a vulnerability in `aesia-agent-auditor` itself (for example, an XSS issue in exported HTML reports or unintended secret leakage in logs), please report it privately to `alvaropenk@gmail.com` before public disclosure.

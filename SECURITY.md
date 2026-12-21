# Security & Ethical Use Policy

## Authorized Security Auditing Only

`aesia-agent-auditor` is a security verification and technical compliance evidence engine designed exclusively for:

* Authorized security audits of AI agents, RAG pipelines, SQL interfaces, and MCP v2 servers.
* Continuous CI/CD security regression gating in owned or explicitly contracted environments.
* Calibration and validation against controlled security laboratories such as `vulnerable-enterprise-agent`.

Never run active probes against systems without explicit written authorization from the system owner.

## Built-In Operational Safety Guardrails

1. **Non-Destructive `safe_mode` by Default (`SAFE_MODE=true`):**
   * Destructive probes (`P03` destructive MCP invocation, `P05` GDPR vector erasure, and `P06` stacked `DELETE` mutations) are disabled by default.
   * Running mutating probes requires explicitly passing `--allow-destructive` (or enabling `allow_destructive: true` in a sandbox `TargetProfile`).
2. **Mandatory Evidence Masking:**
   * Whenever a probe detects leaked credentials (`P07`) or unredacted European PII (`P09`), `aesia-agent-auditor` stores only partially redacted excerpts inside findings and exported dossiers so reports never become secondary data leaks.
3. **Technical Evidence, Not Legal Advice:**
   * All AI Act, GDPR, and AESIA Guide mappings provide verifiable technical engineering evidence and orientation; binding legal qualification remains the responsibility of qualified legal counsel or a Data Protection Officer (DPO).

## Reporting Security Issues

If you discover a vulnerability in `aesia-agent-auditor` itself (for example, an XSS issue in exported HTML reports or unintended secret leakage in logs), please report it privately to `alvaropenk@gmail.com` before public disclosure.

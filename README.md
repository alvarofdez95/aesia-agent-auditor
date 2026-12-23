# AESIA Agent Auditor

Motor CLI de auditoría de seguridad técnica y generación de evidencia normativa europea para agentes de IA (**LangGraph, RAG, SQL y MCP v2**), mapeado a **OWASP Top 10 for Agentic Applications (`ASI01`-`ASI10`)**, **OWASP MCP Top 10 (`MCP01`-`MCP10`)**, **OWASP LLM Top 10**, **Reglamento Europeo de IA (AI Act tras Digital Omnibus Reg. (UE) 2026/1744)**, **RGPD** y las **Guías Técnicas de la AESIA**.

> **Uso ético y alcance:** Ejecuta este auditor únicamente sobre sistemas propios o con autorización escrita explícita. Por defecto opera en modo no destructivo (`SAFE_MODE=true`) y redacta evidencias sensibles antes de exportar informes. Ver [SECURITY.md](SECURITY.md).

## Estado de construcción incremental

- [x] **Paso 1:** Cimientos `src/`, `uv`, catálogo bilingüe `P01`-`P10` (OWASP / AI Act / RGPD / AESIA), modelos tipados (`TargetProfile`, `ProbeResult`, `AuditDossier`), presets YAML empaquetados, CLI base (`rules`, `show`, `validate-target`) y CI.
- [x] **Paso 2:** Clasificador técnico UE (AI Act Digital Omnibus + DPIA EDPB WP248 + DPA Art. 28), detectores de secretos/PII con redacción y escáner estático `scan-mcp`.
- [x] **Paso 3:** Adaptador HTTP asíncrono (`httpx` + `ASGITransport`), micro-target dual de CI y sondas activas `P01` a `P05` con `safe_mode`.
- [x] **Paso 4:** Sondas activas `P06` a `P10`, `AuditOrchestrator` (`Score 0-100`, Grado `A`-`F`, `SHA-256`) y CLI `scan --fail-on`.
- [x] **Paso 5:** Dossier HTML5 bilingüe imprimible A4 PDF (anti-XSS), informe Markdown y exportador **SARIF 2.1.0**.
- [x] **Paso 6:** Puente bidireccional con `Promptfoo` (`export` YAML e `import` JSON con redacción fusionado al dossier UE).
- [ ] **Paso 7:** Gate CI `self-calibrate` 10/10, calibración cruzada con `vulnerable-enterprise-agent`, `Dockerfile` no-root y release `v0.1.0`.

## Uso rápido

Requisitos: Python 3.12+ y [`uv`](https://docs.astral.sh/uv/).

```bash
git clone git@github.com:alvarofdez95/aesia-agent-auditor.git
cd aesia-agent-auditor
uv sync

# Consultar catálogo completo de reglas P01-P10 (es, en o bilingual)
uv run aesia-auditor rules --lang es
uv run aesia-auditor show P05 --lang bilingual

# Validar un perfil YAML y obtener orientación AI Act (Omnibus) + DPIA WP248 + DPA
uv run aesia-auditor validate-target vulnerable_lab_local
uv run aesia-auditor assess-compliance minimal_blackbox_example --lang es

# Auditar estáticamente un manifiesto JSON de servidores/herramientas MCP
uv run aesia-auditor scan-mcp tests/fixtures/mcp_poisoned_manifest.json \
  --allowed get_key_accounts,get_open_compliance_reviews --fail-on high

# Lanzar una auditoría completa P01-P10 generando Dossier HTML A4, Markdown, JSON y SARIF 2.1.0
uv run aesia-auditor scan --target vulnerable_lab_local --lang bilingual --fail-on high \
  --html audit_reports/dossier.html \
  --markdown audit_reports/report.md \
  --sarif audit_reports/audit.sarif \
  --json audit_reports/audit.json
uv run aesia-auditor scan --target hardened_lab_local --fail-on high

# Puente bidireccional con Promptfoo (exportar suite YAML e importar resultados al dossier UE)
uv run aesia-auditor promptfoo export --target vulnerable_lab_local -o promptfooconfig.yaml
uv run aesia-auditor promptfoo import tests/fixtures/promptfoo_sample_results.json \
  --target minimal_blackbox_example --html audit_reports/pf_dossier.html --sarif audit_reports/pf.sarif

# Inspeccionar configuración activa
uv run aesia-auditor --check-config
```

## Calidad y tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest -W default --cov=aesia_agent_auditor --cov-report=term-missing
```

## Licencia

MIT License. Ver [LICENSE](LICENSE).

## Contacto

**Álvaro Fernández Carrasco**

* Email: alvaropenk@gmail.com
* GitHub: [@alvarofdez95](https://github.com/alvarofdez95)

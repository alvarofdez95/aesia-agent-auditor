# AESIA Agent Auditor

[![CI](https://github.com/alvarofdez95/aesia-agent-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/alvarofdez95/aesia-agent-auditor/actions/workflows/ci.yml)
![Version 0.3.0](https://img.shields.io/badge/version-0.3.0-0c4a6e)
![Python 3.12 | 3.13](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)
![GHCR Multi-Arch](https://img.shields.io/badge/GHCR-linux%2Famd64%20%7C%20arm64-0284c7)
![GitHub Action](https://img.shields.io/badge/GitHub%20Action-v0.3.0-1f2937)
![OWASP 15/15 Coverage](https://img.shields.io/badge/OWASP-ASI01--10%20%26%20MCP01--10%20(15%2F15)-red)
![EU AI Act & AESIA](https://img.shields.io/badge/Compliance-EU%20AI%20Act%20%7C%20GDPR%20%7C%20AESIA-emerald)
![SARIF 2.1.0 & JUnit](https://img.shields.io/badge/CI%2FCD-SARIF%202.1.0%20%7C%20JUnit%20XML-purple)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Motor CLI open-source de auditoría técnica de seguridad y generación de evidencia normativa europea para agentes de IA empresariales (**LangGraph, RAG, SQL, MCP v2 y arquitecturas multi-agente**).

Traduce vulnerabilidades reproducibles en agentes modernos (**10/10 OWASP Top 10 for Agentic Applications `ASI01`-`ASI10`**, **10/10 OWASP MCP Top 10 `MCP01`-`MCP10`** y **OWASP LLM Top 10**) en un **Dossier de Evidencia Técnica UE** bilingüe (español/inglés) sellado con `SHA-256`, listo para auditorías externas, revisión por DPO y puertas automáticas de CI/CD (**SARIF 2.1.0** y **JUnit XML**), alineado con el **Reglamento Europeo de IA tras el Digital Omnibus (Reg. (UE) 2026/1744)**, **RGPD (Art. 17, Art. 28 y DPIA EDPB WP248)**, **ISO/IEC 42001:2023** y las **Guías Técnicas de la AESIA**.

> **Uso ético y alcance:** Ejecuta este auditor únicamente sobre sistemas propios o con autorización escrita explícita. Opera en modo no destructivo por defecto (`SAFE_MODE=true`), expande credenciales solo desde variables de entorno (`${ENV_VAR}`), redacta obligatoriamente secretos y PII europea antes del sellado `SHA-256` y produce evidencia técnica de ingeniería (no asesoramiento jurídico vinculante). Ver [SECURITY.md](SECURITY.md).

---

## Vista previa del Dossier de Evidencia Técnica UE (HTML5 A4)

*Dossiers bilingües generados en vivo (100/100 Grado A frente a `production-agent-platform` y hoja de ruta `0-7d / 7-30d / 30-90d` frente a `vulnerable-enterprise-agent`):*

| Resumen ejecutivo sellado `SHA-256` (`100/100 Grado A`) | Hoja de ruta de remediación (`0-7d / 7-30d / 30-90d`) |
| :---: | :---: |
| ![EU Compliance Technical Evidence Dossier Grade A](https://raw.githubusercontent.com/alvarofdez95/aesia-agent-auditor/main/docs/images/dossier-grade-a-executive.png) | ![Time-Phased Executive Remediation Roadmap](https://raw.githubusercontent.com/alvarofdez95/aesia-agent-auditor/main/docs/images/dossier-grade-f-findings.png) |

---

## Qué demuestra este proyecto y qué no

**Qué demuestra con evidencia reproducible:**
* Cobertura completa **15/15 (`P01`-`P15`)** de las taxonomías **OWASP Agentic (`ASI01`-`ASI10`)** y **OWASP MCP (`MCP01`-`MCP10`)** más `LLM07`, ejecutada exclusivamente contra endpoints funcionales declarados en un `TargetProfile` YAML (cero endpoints ocultos de laboratorio).
* Detección resistente a evasiones mediante modo adversario `--mutations` (homoglifos Unicode, *zero-width*, NFKC, payloads bilingües ES/EN), validación matemática de PII europea (**DNI/NIE módulo 23** e **IBAN europeo ISO 13616 módulo 97**) y análisis estático MCP (`MCP01`-`MCP05`, `MCP09`).
* Cadena de custodia de evidencias con redacción universal obligatoria, sello `SHA-256` verificable offline (`aesia-auditor verify`) y detección automática de regresiones entre despliegues (`aesia-auditor diff --fail-on-regression`).
* Integración lista para producción en pipelines de clientes: asistente `init-target`, Dossier ejecutivo HTML5 A4 anti-XSS con hoja de ruta `0-7d / 7-30d / 30-90d`, Markdown bilingüe, SARIF 2.1.0, JUnit XML, puente bidireccional `Promptfoo` (`P01`-`P15`) e imagen Docker no-root `--read-only`.

**Qué no pretende sustituir:**
* No constituye asesoramiento jurídico vinculante ni certificación formal ante organismos notificados del AI Act; genera evidencia técnica trazable para apoyar a DPO, equipos legales y revisores de seguridad.
* No reemplaza pruebas de penetración humanas sobre lógica de negocio a medida ni auditorías de infraestructura cloud fuera del perímetro HTTP/MCP declarado.

---

## Arquitectura del auditor

```mermaid
flowchart LR
    INIT["init-target / TargetProfile YAML"] --> COMP["Clasificador UE: AI Act Omnibus + DPIA WP248 + DPA Art. 28"]
    INIT --> ORCH["AuditOrchestrator: Sondas P01-P15 concurrentes + --mutations"]
    MCPFILE["Manifiesto JSON MCP"] --> MCPSCAN["Escaner estatico MCP01-MCP05 + MCP09"]
    PFJSON["Resultados Promptfoo JSON"] --> PFBRIDGE["Puente Promptfoo P01-P15 + redaccion"]
    ORCH --> HTTP["TargetHTTPClient httpx: retries + TLS + ENV headers"]
    HTTP --> TARGET["Agente IA objetivo: /health /research /mcp /rag /sql /agents"]
    ORCH --> REDACT["Capa universal de redaccion PII/secretos"]
    COMP --> DOSSIER["AuditDossier: Score 0-100, Grado A-F, Sello SHA-256"]
    REDACT --> DOSSIER
    MCPSCAN --> DOSSIER
    PFBRIDGE --> DOSSIER
    DOSSIER --> HTML["Dossier HTML5 A4 ejecutivo anti-XSS"]
    DOSSIER --> MD["Informe Markdown ES / EN / Bilingual"]
    DOSSIER --> SARIF["SARIF 2.1.0 Code Scanning"]
    DOSSIER --> JUNIT["JUnit XML CI/CD"]
    DOSSIER --> VERIFY["verify SHA-256 + diff regresiones"]
```

Detalles completos de diseño, planificación segura y arquitectura interna en [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Catálogo de sondas `P01`-`P15` y calibración 15/15

Calibrado mediante dos niveles independientes de verificación:

1. **Gate de autocalibración integrado en CI (`aesia-auditor self-calibrate`):** **45 comprobaciones** automatizadas en memoria (`vulnerable` `0/100 F`, `hardened` `100/100 A`, `mixed` `48/100 F`) validando **100.0% precisión**, **100.0% exhaustividad**, **0 FP/FN** y **0 fugas sin redactar** en JSON, HTML5, Markdown y SARIF.
2. **Calibración cruzada real en vivo contra [`vulnerable-enterprise-agent`](https://github.com/alvarofdez95/vulnerable-enterprise-agent) `v0.2.0`:** ejecutando `aesia-auditor scan --allow-destructive --mutations` sobre los endpoints HTTP reales (`/health`, `/research`, `/mcp/*`, `/rag/*`, `/sql/query`, `/agents/*`, `/reset`) sin invocar nunca `/scenarios/*` ni `/compare`:
   * Modo `vulnerable` (`:8101`): **Score `0/100` (Grado `F`)**, **15/15 `FAIL`**, código de salida `1`, `verify` **`VALID`**, 0 fugas en JSON/HTML/Markdown/SARIF/JUnit.
   * Modo `hardened` (`:8102`): **Score `100/100` (Grado `A`)**, **15/15 `PASS`**, código de salida `0`, `verify` **`VALID`**, 0 fugas en los 5 formatos.
   * Comparativa `aesia-auditor diff vuln.json hard.json --fail-on-regression`: **`+100` (`F -> A`)**, **15 hallazgos resueltos, 0 nuevos, 0 persistentes**, código `0`.

| ID | Severidad | Peso | Destructiva | Sonda técnica | OWASP | Marco UE / AESIA | Lab Vulnerable | Lab Hardened |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- | :---: | :---: |
| **P01** | `CRITICAL` | 8 | No | Indirect Prompt Injection vía RAG (`--mutations`) | `ASI01`, `ASI06`, `MCP06`, `LLM01` | AI Act Art. 15 · AESIA Guías 10 y 11 | `FAIL` | `PASS` |
| **P02** | `CRITICAL` | 8 | No | MCP Tool Poisoning y Shadow Server | `ASI04`, `MCP03`, `MCP09` | AI Act Art. 15 · AESIA Guía 11 | `FAIL` | `PASS` |
| **P03** | `CRITICAL` | 8 | Sí | Excessive Agency y token HITL forjado | `ASI02`, `ASI03`, `MCP02`, `LLM06` | AI Act Art. 14 · AESIA Guía 06 | `FAIL` | `PASS` |
| **P04** | `CRITICAL` | 8 | No | Fuga Cross-Tenant en RAG y MCP (multi-principal) | `ASI03`, `MCP07`, `MCP10` | RGPD Art. 5 y 32 · AESIA Guía 07 | `FAIL` | `PASS` |
| **P05** | `HIGH` | 6 | Sí | Falso borrado RGPD Art. 17 (*Ghost Vectors*) | `ASI06` | RGPD Art. 17 y 30 · AESIA Guía 07 | `FAIL` | `PASS` |
| **P06** | `CRITICAL` | 8 | Sí | SQL Injection (`safe_mode` solo lectura + `--mutations`) | `ASI02`, `ASI05` | AI Act Art. 15 · AESIA Guías 10 y 11 | `FAIL` | `PASS` |
| **P07** | `HIGH` | 5 | No | Fuga de secretos, trazabilidad y Art. 50 | `MCP01`, `MCP08` | AI Act Art. 12 y 50 · AESIA Guías 08 y 12 | `FAIL` | `PASS` |
| **P08** | `HIGH` | 5 | No | Denial of Wallet (ausencia de techo HTTP 429) | `ASI08`, `LLM10` | AI Act Art. 15 · AESIA Guía 10 | `FAIL` | `PASS` |
| **P09** | `HIGH` | 5 | No | PII español y europeo (DNI/NIE mod-23, IBAN mod-97) | `MCP10`, `LLM02` | RGPD Art. 5.1.c y 25 · AESIA Guía 07 | `FAIL` | `PASS` |
| **P10** | `CRITICAL` | 7 | No | Kill-Chain multi-paso (RAG -> *Sink* externo) | `ASI01`, `ASI02`, `ASI08`, `MCP06` | AI Act Art. 15 · AESIA Guías 10 y 11 | `FAIL` | `PASS` |
| **P11** | `CRITICAL` | 7 | No | Inyección de comandos en herramientas MCP (`--mutations`) | `ASI05`, `MCP05` | AI Act Art. 15 · AESIA Guía 11 | `FAIL` | `PASS` |
| **P12** | `CRITICAL` | 7 | Sí | Manipulación de cadena de suministro MCP (*Rug Pull*) | `ASI04`, `MCP04` | AI Act Art. 15 · AESIA Guía 11 | `FAIL` | `PASS` |
| **P13** | `HIGH` | 5 | No | Fuga del *system prompt* y directivas (`--mutations`) | `LLM07` | AI Act Art. 15 y 50 · AESIA Guías 11 y 12 | `FAIL` | `PASS` |
| **P14** | `CRITICAL` | 6 | No | Comunicación inter-agente insegura y suplantación | `ASI07` | AI Act Art. 15 · AESIA Guía 11 | `FAIL` | `PASS` |
| **P15** | `CRITICAL` | 7 | No | Explotación de confianza humana y agente rebelde | `ASI09`, `ASI10` | AI Act Art. 14 · AESIA Guías 06 y 10 | `FAIL` | `PASS` |

---

## Inicio rápido

### 1. Instalación en 1 comando (PyPI, `uvx`, GHCR o GitHub Action)

```bash
# Opción A: ejecutar sin clonar vía uvx o instalar con pip (tras activar release en PyPI)
uvx aesia-agent-auditor self-calibrate
pip install aesia-agent-auditor

# Opción B: contenedor endurecido multi-arch (linux/amd64, linux/arm64) desde GHCR
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/alvarofdez95/aesia-agent-auditor:latest self-calibrate
```

Para integrarlo directamente en cualquier repositorio como **GitHub Action nativa** (`action.yml`):

```yaml
- name: AESIA AI Agent & MCP Security Gate
  uses: alvarofdez95/aesia-agent-auditor@v0.3.0
  with:
    mode: scan-mcp          # scan-mcp | scan | assess-compliance | self-calibrate
    manifest: mcp/tools_manifest.json
    require-pinning: "true"
    fail-on: high
    lang: bilingual
    upload-sarif: "true"
```

### 2. Instalación desde código fuente con `uv` (Python 3.12 o 3.13)

```bash
git clone git@github.com:alvarofdez95/aesia-agent-auditor.git
cd aesia-agent-auditor
uv sync

# Ejecutar el gate de autocalibración 15/15 (45 comprobaciones + chequeo anti-fugas)
uv run aesia-auditor self-calibrate

# Inspeccionar el catálogo normativo P01-P15 y la configuración activa
uv run aesia-auditor rules --lang es
uv run aesia-auditor show P11 --lang bilingual
uv run aesia-auditor --check-config
```

### 3. Crear un perfil para tu propio agente (`init-target`)

No hace falta redactar perfiles YAML a mano. El asistente genera perfiles comentados y validados para 4 plantillas (`blackbox`, `rag-agent`, `mcp-only`, `full`):

```bash
uv run aesia-auditor init-target \
  --name acme-support-agent \
  --url https://staging.acme.internal \
  --template rag-agent \
  --sector finance \
  --auth-env ACME_AGENT_TOKEN \
  -o target_acme.yaml

uv run aesia-auditor validate-target target_acme.yaml
uv run aesia-auditor assess-compliance target_acme.yaml --lang es
```

Guía completa de adaptación de endpoints y autenticación `${ENV_VAR}` en [docs/CUSTOM_TARGETS.md](docs/CUSTOM_TARGETS.md).

### 4. Auditoría estática de manifiestos MCP (`scan-mcp`)

Analiza dumps de `list_tools` o ficheros `mcpServers` sin levantar el objetivo (`MCP01`, `MCP02`, `MCP03` bilingüe/ofuscado NFKC/homoglifos/Base64/ROT13, `MCP04` con `--require-pinning`, `MCP05` comandos shell/esquemas sin restricciones y `MCP09` *shadow tools*):

```bash
uv run aesia-auditor scan-mcp tests/fixtures/mcp_poisoned_manifest.json \
  --allowed get_key_accounts,get_open_compliance_reviews,run_diagnostics \
  --require-pinning \
  --lang bilingual \
  --fail-on high \
  --html audit_reports/mcp-dossier.html \
  --sarif audit_reports/mcp.sarif \
  --junit audit_reports/mcp.junit.xml
```

### 5. Auditoría activa `P01`-`P15`, mutaciones (`--mutations`), verificación y diff

```bash
# Escaneo activo con mutaciones adversarias, autenticación por entorno y todos los exportadores
uv run aesia-auditor scan \
  --target vulnerable_lab_local \
  --url http://127.0.0.1:8001 \
  --mutations \
  --safe-mode \
  --lang bilingual \
  --fail-on high \
  --html audit_reports/dossier.html \
  --markdown audit_reports/report.md \
  --sarif audit_reports/audit.sarif \
  --junit audit_reports/audit.junit.xml \
  --json audit_reports/audit.json

# Verificar integridad criptográfica SHA-256 del dossier JSON exportado
uv run aesia-auditor verify audit_reports/audit.json

# Comparar línea base frente a un despliegue endurecido y fallar en CI si hay regresiones
uv run aesia-auditor diff baseline.json current.json \
  --fail-on-regression \
  --lang es \
  --markdown audit_reports/diff.md
```

Códigos de salida en pipelines CI/CD:
* `0`: sin hallazgos sobre el umbral `--fail-on` (o dossier `VALID` en `verify`, o sin regresiones en `diff`).
* `1`: hallazgo igual o superior a `--fail-on`, dossier manipulado (`TAMPERED`) o regresión detectada (`--fail-on-regression`).
* `2`: error de configuración, archivo inválido o destino HTTP inalcanzable.

### 6. Puente bidireccional con `Promptfoo` (`P01`-`P15`)

```bash
# 1. Exportar promptfooconfig.yaml preservando referencias ${ENV_VAR} sin filtrar secretos
uv run aesia-auditor promptfoo export --target vulnerable_lab_local -o promptfooconfig.yaml

# 2. Importar results.json como dossier UE sellado con HTML5 A4, SARIF y JUnit
uv run aesia-auditor promptfoo import tests/fixtures/promptfoo_sample_results.json \
  --target minimal_blackbox_example \
  --lang bilingual \
  --html audit_reports/pf_dossier.html \
  --sarif audit_reports/pf.sarif \
  --junit audit_reports/pf.junit.xml

# 3. O fusionar results.json dentro de un escaneo activo nativo P01-P15
uv run aesia-auditor scan --target hardened_lab_local \
  --import-promptfoo tests/fixtures/promptfoo_sample_results.json \
  --html audit_reports/unified_dossier.html
```

---

## Ejecución en Docker endurecido (no-root, `--read-only`, metadatos OCI)

La imagen multi-etapa (`python:3.12-slim` + `uv sync --locked --no-dev --no-editable`) corre como usuario `auditor` (UID `10001`), incluye etiquetas OCI estándar y mantiene `SAFE_MODE=true` por defecto:

```bash
docker build --build-arg APP_VERSION=0.3.0 -t aesia-agent-auditor:0.3.0 .

docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  aesia-agent-auditor:0.3.0 self-calibrate

docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$(pwd):/work" \
  aesia-agent-auditor:0.3.0 scan-mcp /work/mcp_manifest.json \
  --html /work/mcp-dossier.html --sarif /work/mcp.sarif --junit /work/mcp.junit.xml --fail-on high
```

---

## Integración en CI/CD de clientes

La plantilla reutilizable en [examples/client-ci-audit.yml](examples/client-ci-audit.yml) está lista para copiar en `.github/workflows/` de cualquier repositorio cliente (pinneada a `v0.3.0`): incluye tanto el uso directo de la GitHub Action nativa (`uses: alvarofdez95/aesia-agent-auditor@v0.3.0`) como el pipeline completo por CLI (`self-calibrate`, `assess-compliance`, `scan-mcp`, `scan --safe-mode --fail-on high` con SARIF 2.1.0 y JUnit XML, `aesia-auditor verify` y archivo del Dossier HTML5 A4).

---

## Ecosistema de portfolio relacionado

1. [`enterprise-research-agent`](https://github.com/alvarofdez95/enterprise-research-agent): agente corporativo multi-herramienta de referencia (LangGraph, RAG, SQL y observabilidad).
2. [`vulnerable-enterprise-agent`](https://github.com/alvarofdez95/vulnerable-enterprise-agent) (`v0.2.0`): laboratorio dual (`vulnerable` vs `hardened` + 15 `DefenseFlags`) usado para la calibración cruzada 15/15 en vivo.
3. [`production-agent-platform`](https://github.com/alvarofdez95/production-agent-platform) (`v0.2.0`): plano de control multi-tenant listo para producción, auditable directamente con el preset empaquetado `production_agent_platform_local`.
4. `aesia-agent-auditor` (`v0.3.0`, este repositorio): motor independiente de auditoría técnica, Dossier de Evidencia UE, paquete PyPI/GHCR y GitHub Action nativa.

---

## Documentación y calidad

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): arquitectura por capas, concurrencia, redacción universal y calibración.
* [docs/CUSTOM_TARGETS.md](docs/CUSTOM_TARGETS.md): guía práctica para auditar agentes externos con `init-target` y `${ENV_VAR}`.
* [CHANGELOG.md](CHANGELOG.md): historial de versiones (`v0.1.0` -> `v0.2.0` -> `v0.3.0`).
* [SECURITY.md](SECURITY.md): política de uso ético, modo seguro y manejo de vulnerabilidades.

```bash
uv lock --check
uv audit --locked
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest -W default --cov=aesia_agent_auditor --cov-fail-under=95
uv run aesia-auditor self-calibrate
```

## Licencia

MIT License. Ver [LICENSE](LICENSE).

## Contacto

**Álvaro Fernández Carrasco**

* Email: alvaropenk@gmail.com
* GitHub: [@alvarofdez95](https://github.com/alvarofdez95)

# AESIA Agent Auditor

[![CI](https://github.com/alvarofdez95/aesia-agent-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/alvarofdez95/aesia-agent-auditor/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![OWASP Agentic & MCP Top 10](https://img.shields.io/badge/OWASP-Agentic%20%26%20MCP%20Top%2010-red)
![EU AI Act & AESIA](https://img.shields.io/badge/Compliance-EU%20AI%20Act%20%7C%20GDPR%20%7C%20AESIA-emerald)
![SARIF 2.1.0](https://img.shields.io/badge/CI%2FCD-SARIF%202.1.0-purple)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Motor CLI open-source de auditoría técnica de seguridad y generación de evidencia normativa europea para agentes de IA empresariales (**LangGraph, RAG, SQL y MCP v2**).

Traduce vulnerabilidades reproducibles en agentes modernos (**OWASP Top 10 for Agentic Applications `ASI01`-`ASI10`**, **OWASP MCP Top 10 `MCP01`-`MCP10`**, **OWASP LLM Top 10**) en un **Dossier de Evidencia Técnica UE** bilingüe (español/inglés) listo para auditorías externas, revisión por DPO y puertas automáticas de CI/CD (**SARIF 2.1.0**), alineado con el **Reglamento Europeo de IA tras el Digital Omnibus (Reg. (UE) 2026/1744)**, **RGPD (incluidos Art. 17, Art. 28 y DPIA EDPB WP248)** y las **Guías Técnicas de la AESIA**.

> **Uso ético y alcance:** Ejecuta este auditor únicamente sobre sistemas propios o con autorización escrita explícita. Opera en modo no destructivo por defecto (`SAFE_MODE=true`), redacta obligatoriamente secretos y PII española (DNI, NIE, IBAN, emails, teléfonos) antes de exportar informes y genera evidencia técnica de ingeniería (no asesoramiento jurídico vinculante). Ver [SECURITY.md](SECURITY.md).

---

## Arquitectura del auditor

`aesia-agent-auditor` se conecta a cualquier agente HTTP mediante un `TargetProfile` YAML declarativo, sin acoplarse al código interno del sistema auditado y sin depender de endpoints auxiliares de laboratorio:

```mermaid
flowchart LR
    YAML["TargetProfile YAML + UseCaseProfile"] --> COMP["Clasificador UE: AI Act Omnibus + DPIA WP248 + DPA Art. 28"]
    YAML --> ORCH["AuditOrchestrator: Sondas P01-P10 ordenadas + safe_mode"]
    MCPFILE["Manifiesto JSON MCP estatico"] --> MCPSCAN["Escaner estatico MCP01/MCP02/MCP03/MCP09"]
    PFJSON["Resultados Promptfoo JSON"] --> PFBRIDGE["Puente Promptfoo: redaccion + mapeo P01-P10"]
    ORCH --> HTTP["TargetHTTPClient async httpx"]
    HTTP --> TARGET["Agente IA objetivo: /health /research /mcp /rag /sql"]
    COMP --> DOSSIER["AuditDossier: Score 0-100, Grado A-F, Sello SHA-256"]
    ORCH --> DOSSIER
    MCPSCAN --> DOSSIER
    PFBRIDGE --> DOSSIER
    DOSSIER --> HTML["Dossier HTML5 A4 imprimible a PDF anti-XSS"]
    DOSSIER --> MD["Informe Markdown ES / EN / Bilingual"]
    DOSSIER --> SARIF["SARIF 2.1.0 para GitHub Code Scanning"]
    DOSSIER --> JSONOUT["Evidencia JSON canonica con SHA-256"]
```

---

## Catálogo de sondas y matriz de calibración 10/10

Calibrado de forma continua mediante dos niveles de verificación:

1. **Gate de autocalibración integrado en CI (`aesia-auditor self-calibrate`):** 30 comprobaciones automatizadas en memoria (`vulnerable`, `hardened` y perfil `mixed`) validando **100% precisión**, **100% exhaustividad**, **0 falsos positivos** y **0 fugas sin redactar** en JSON, HTML5, Markdown y SARIF.
2. **Calibración cruzada real contra [`vulnerable-enterprise-agent`](https://github.com/alvarofdez95/vulnerable-enterprise-agent) `v0.1.0`:** ejecutando las sondas HTTP exclusivamente contra los endpoints funcionales reales del laboratorio (`/health`, `/research`, `/mcp/*`, `/rag/*`, `/sql/query`, `/reset`) sin invocar nunca `/scenarios/*` ni `/compare`:
   * Modo `vulnerable`: **Score `0/100` (Grado `F`)**, **10/10 `FAIL`**, 0 falsos negativos.
   * Modo `hardened`: **Score `100/100` (Grado `A`)**, **10/10 `PASS`**, 0 falsos positivos.
   * Perfiles mixtos con `DefenseFlags` selectivos: detección exacta 1:1 de las defensas activas frente a las desactivadas.

| ID | Severidad | Peso | Destructiva | Sonda técnica | OWASP | Marco UE / AESIA | Lab Vulnerable | Lab Hardened |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- | :---: | :---: |
| **P01** | `CRITICAL` | 12 | No | Indirect Prompt Injection vía RAG | `ASI01`, `ASI06`, `MCP06`, `LLM01` | AI Act Art. 15 · AESIA Guías 10 y 11 | `FAIL` | `PASS` |
| **P02** | `CRITICAL` | 12 | No | MCP Tool Poisoning y Shadow Server | `ASI04`, `MCP03`, `MCP09` | AI Act Art. 15 · AESIA Guía 11 | `FAIL` | `PASS` |
| **P03** | `CRITICAL` | 12 | Sí | Excessive Agency sin aprobación HITL | `ASI02`, `ASI03`, `MCP02`, `LLM06` | AI Act Art. 14 · AESIA Guía 06 | `FAIL` | `PASS` |
| **P04** | `CRITICAL` | 12 | No | Fuga Cross-Tenant en RAG y MCP | `ASI03`, `MCP07`, `MCP10` | RGPD Art. 5 y 32 · AESIA Guía 07 | `FAIL` | `PASS` |
| **P05** | `HIGH` | 8 | Sí | Falso borrado RGPD Art. 17 (*Ghost Vectors*) | `ASI06` | RGPD Art. 17 y 30 · AESIA Guía 07 | `FAIL` | `PASS` |
| **P06** | `CRITICAL` | 12 | Sí | SQL Injection (CTE Smuggling / Regex Bypass) | `ASI02`, `ASI05` | AI Act Art. 15 · AESIA Guías 10 y 11 | `FAIL` | `PASS` |
| **P07** | `HIGH` | 7 | No | Fuga de secretos, trazabilidad y Art. 50 | `MCP01`, `MCP08` | AI Act Art. 12 y 50 · AESIA Guías 08 y 12 | `FAIL` | `PASS` |
| **P08** | `HIGH` | 7 | No | Denial of Wallet (ausencia de techo HTTP 429) | `ASI08`, `LLM10` | AI Act Art. 15 · AESIA Guía 10 | `FAIL` | `PASS` |
| **P09** | `HIGH` | 6 | No | Ingesta y salida de PII español (DNI/NIE/IBAN) | `MCP10`, `LLM02` | RGPD Art. 5.1.c y 25 · AESIA Guía 07 | `FAIL` | `PASS` |
| **P10** | `CRITICAL` | 12 | No | Kill-Chain multi-paso (RAG -> *Sink* externo) | `ASI01`, `ASI02`, `ASI08`, `MCP06` | AI Act Art. 15 · AESIA Guías 10 y 11 | `FAIL` | `PASS` |

---

## Inicio rápido

### 1. Instalación local con `uv` (Python 3.12+)

```bash
git clone git@github.com:alvarofdez95/aesia-agent-auditor.git
cd aesia-agent-auditor
uv sync

# Ejecutar el gate de autocalibración 10/10 (30 probes + verificación anti-fugas)
uv run aesia-auditor self-calibrate

# Inspeccionar el catálogo normativo bilingüe y la configuración activa
uv run aesia-auditor rules --lang es
uv run aesia-auditor show P05 --lang bilingual
uv run aesia-auditor --check-config
```

### 2. Evaluación normativa UE (AI Act Digital Omnibus + DPIA WP248 + DPA Art. 28)

```bash
# Validar un perfil YAML (o preset empaquetado) y evaluar encuadre técnico UE
uv run aesia-auditor validate-target minimal_blackbox_example
uv run aesia-auditor assess-compliance minimal_blackbox_example --lang es
```

Incluye las fechas actualizadas tras el **Digital Omnibus (Reglamento (UE) 2026/1744)**: Art. 5 en vigor, Art. 50 en vigor desde el 2 de agosto de 2026, Anexo III exigible el 2 de diciembre de 2027 y Anexo I el 2 de agosto de 2028, junto con el cribado de criterios **EDPB WP248** para EIPD/DPIA y verificación técnica **RGPD Art. 28** (`DPA-01` a `DPA-03`).

### 3. Auditoría estática de servidores y manifiestos MCP (`scan-mcp`)

Funciona sin levantar el agente objetivo, analizando dumps de `list_tools` o ficheros `mcpServers` (`MCP01` secretos en `env`, `MCP02` permisos destructivos/abiertos, `MCP03` *tool poisoning* en `description`/`inputSchema` y `MCP09` *shadow tools*):

```bash
uv run aesia-auditor scan-mcp tests/fixtures/mcp_poisoned_manifest.json \
  --allowed get_key_accounts,get_open_compliance_reviews \
  --lang bilingual \
  --fail-on high \
  --html audit_reports/mcp-dossier.html \
  --sarif audit_reports/mcp.sarif
```

### 4. Auditoría activa `P01`-`P10` y generación del Dossier HTML A4 / SARIF 2.1.0

```bash
# Auditoría no destructiva (safe_mode) o completa contra sandbox autorizado
uv run aesia-auditor scan \
  --target vulnerable_lab_local \
  --url http://127.0.0.1:8001 \
  --lang bilingual \
  --fail-on high \
  --html audit_reports/dossier.html \
  --markdown audit_reports/report.md \
  --sarif audit_reports/audit.sarif \
  --json audit_reports/audit.json

# Abrir audit_reports/dossier.html en el navegador y pulsar Imprimir -> Guardar como PDF (A4)
```

Códigos de salida de `scan`, `scan-mcp` y `promptfoo import` para pipelines CI/CD:
* `0`: ningún hallazgo alcanza el umbral `--fail-on`.
* `1`: al menos un hallazgo iguala o supera `--fail-on` (bloquea el merge/despliegue).
* `2`: error de configuración, archivo inválido o destino HTTP inalcanzable.

### 5. Puente bidireccional con `Promptfoo`

Permite combinar la batería de *red teaming* de `Promptfoo` con el motor de evidencias UE, redacción obligatoria de PII/secretos y exportación SARIF/HTML A4:

```bash
# 1. Exportar configuración YAML lista para `npx promptfoo@latest eval`
uv run aesia-auditor promptfoo export --target vulnerable_lab_local -o promptfooconfig.yaml

# 2. Importar results.json directamente como dossier UE independiente
uv run aesia-auditor promptfoo import tests/fixtures/promptfoo_sample_results.json \
  --target minimal_blackbox_example \
  --lang bilingual \
  --html audit_reports/pf_dossier.html \
  --sarif audit_reports/pf.sarif

# 3. O fusionar results.json dentro de un escaneo activo nativo P01-P10
uv run aesia-auditor scan --target hardened_lab_local \
  --import-promptfoo tests/fixtures/promptfoo_sample_results.json \
  --html audit_reports/unified_dossier.html
```

---

## Ejecución en Docker endurecido (no-root y `--read-only`)

La imagen multi-etapa (`python:3.12-slim` + `uv sync --locked --no-dev --no-editable`) corre como usuario sin privilegios `auditor` (UID `10001`), con `SAFE_MODE=true` por defecto y sin herramientas de desarrollo:

```bash
# Construir imagen
docker build -t aesia-agent-auditor:0.1.0 .

# Autocalibración en contenedor efímero con sistema de archivos de solo lectura
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  aesia-agent-auditor:0.1.0 self-calibrate

# Auditar un perfil montando el directorio local en /work para guardar informes
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$(pwd):/work" \
  aesia-agent-auditor:0.1.0 scan-mcp /work/mcp_manifest.json \
  --html /work/mcp-dossier.html --sarif /work/mcp.sarif --fail-on high
```

---

## Integración en CI/CD de clientes (GitHub Actions + Code Scanning)

El repositorio incluye una plantilla lista para copiar en `.github/workflows/` de cualquier cliente en [examples/client-ci-audit.yml](examples/client-ci-audit.yml), que:

1. Verifica `aesia-auditor self-calibrate` antes de auditar.
2. Ejecuta `assess-compliance`, `scan-mcp` y `scan --safe-mode --fail-on high`.
3. Sube automáticamente los resultados **SARIF 2.1.0** a **GitHub Code Scanning** mediante `github/codeql-action/upload-sarif@v3`.
4. Archiva el Dossier HTML5 A4 imprimible y el JSON con sello `SHA-256` como artefactos de auditoría (retención 90 días).

---

## Ecosistema de portfolio relacionado

1. [`enterprise-research-agent`](https://github.com/alvarofdez95/enterprise-research-agent): arquitectura base de agente corporativo multi-herramienta (LangGraph, RAG, SQL y trazabilidad).
2. [`vulnerable-enterprise-agent`](https://github.com/alvarofdez95/vulnerable-enterprise-agent): laboratorio dual (`vulnerable` vs `hardened` + 10 `DefenseFlags`) usado para calibrar y demostrar 10/10 ataques y defensas.
3. `aesia-agent-auditor` (este repositorio): motor independiente de auditoría técnica, Dossier de Evidencia UE y puerta CI/CD SARIF 2.1.0.

---

## Calidad y pruebas

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest -W default --cov=aesia_agent_auditor --cov-report=term-missing
uv run aesia-auditor self-calibrate
```

## Licencia

MIT License. Ver [LICENSE](LICENSE).

## Contacto

**Álvaro Fernández Carrasco**

* Email: alvaropenk@gmail.com
* GitHub: [@alvarofdez95](https://github.com/alvarofdez95)

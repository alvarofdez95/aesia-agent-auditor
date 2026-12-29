# Arquitectura de AESIA Agent Auditor (`v0.2.0`)

Este documento describe la arquitectura interna, las decisiones de seguridad operativa y el flujo de datos de `aesia-agent-auditor`.

## 1. Principios de diseño

1. **Cero trampas y cero acoplamiento interno:** el auditor solo invoca endpoints funcionales declarados en un `TargetProfile` YAML (`/health`, `/research`, `/mcp/*`, `/rag/*`, `/sql/query`, `/agents/*`, `/reset`). Nunca consulta endpoints exclusivos de laboratorio como `/scenarios/*` o `/compare`.
2. **Seguridad por defecto (`SAFE_MODE=true`):** las sondas mutantes (`P03` invocación destructiva MCP, `P05` borrado RGPD, `P06` CTEs/consultas `DELETE`, `P12` simulación de *rug pull*) permanecen desactivadas salvo autorización explícita mediante `--allow-destructive` en entornos `sandbox`.
3. **Redacción universal antes del sellado:** toda evidencia técnica (`EvidenceItem.summary` y `redacted_excerpt`) atraviesa `scanners/redaction.py` antes de calcular el digest `SHA-256` del dossier, impidiendo que un informe de auditoría se convierta en una fuga secundaria de credenciales o PII europea.
4. **Determinismo y verificabilidad:** la ejecución concurrente de sondas devuelve siempre resultados ordenados canónicamente (`P01`-`P15`) y produce un `evidence_sha256` verificable offline en tiempo constante (`hmac.compare_digest`).

---

## 2. Arquitectura por módulos

| Capa | Paquete | Responsabilidad |
| :--- | :--- | :--- |
| Catálogo normativo | `aesia_agent_auditor.catalog` | 15 reglas inmutables (`P01`-`P15`, suma de pesos = 100) mapeadas en ES/EN a OWASP Agentic (`ASI01`-`ASI10`), OWASP MCP (`MCP01`-`MCP10`), OWASP LLM, AI Act, RGPD y Guías AESIA (`06`, `07`, `08`, `10`, `11`, `12`). |
| Clasificación UE | `aesia_agent_auditor.compliance` | Encuadre técnico para EU AI Act (Digital Omnibus Reg. (UE) 2026/1744), cribado DPIA EDPB WP248 y controles de encargados RGPD Art. 28 (`DPA-01` a `DPA-03`). |
| Modelos y perfiles | `aesia_agent_auditor.models` | Esquema Pydantic `TargetProfile`, expansión segura `${ENV_VAR}` / `auth_token_env`, generador `init-target` (`templates.py`), `AuditDossier` y verificador `load_and_verify_dossier()`. |
| Adaptador HTTP | `aesia_agent_auditor.adapters` | `TargetHTTPClient` asíncrono sobre `httpx.AsyncClient` con reintentos acotados con *backoff* exponencial (`502`/`503`/`504` y errores transitorios de transporte), `verify_tls` configurable y soporte `ASGITransport`/`MockTransport`. |
| Escáneres | `aesia_agent_auditor.scanners` | Normalización adversaria (`normalization.py`: *zero-width*, NFKC, homoglifos, Base64, ROT13), PII europea (`pii_es.py`: DNI/NIE mod-23, IBAN ISO 13616 mod-97), secretos (`secrets.py`), redacción universal (`redaction.py`) y escáner estático MCP (`mcp_static.py`: `MCP01`-`MCP05`, `MCP09`). |
| Sondas activas | `aesia_agent_auditor.probes` | Sondas `P01`-`P15` (`probes_p01_p05.py`, `probes_p06_p10.py`, `probes_p11_p15.py`) y payloads de mutación adversaria (`mutations.py` para `--mutations`). |
| Motor | `aesia_agent_auditor.engine` | `AuditOrchestrator` (concurrencia acotada, planificación segura, puntuación `0-100`, grado `A`-`F`), comparador `diff_dossiers()` (`diff.py`) y gate autónomo de autocalibración de 45 sondas (`calibration.py`). |
| Reportes | `aesia_agent_auditor.reporters` | Rollups ejecutivos (`executive.py`: mapa OWASP, checklist AESIA, hoja de ruta `0-7d`/`7-30d`/`30-90d`, notas Anexo IV / ISO 42001), Dossier HTML5 A4 anti-XSS (`html_dossier.py`), Markdown bilingüe (`markdown_report.py`), SARIF 2.1.0 (`sarif.py`) y JUnit XML (`junit.py`). |
| Integraciones | `aesia_agent_auditor.integrations` | Puente bidireccional `Promptfoo` (`export` YAML sin filtrar secretos literales e `import` JSON `P01`-`P15` con redacción obligatoria). |

---

## 3. Planificación de concurrencia y aislamiento de estado

```mermaid
flowchart TD
    START["AuditOrchestrator.run_audit()"] --> SPLIT["Particionar sondas seleccionadas"]
    SPLIT --> NON_DEST["Fase 1: Sondas no destructivas P01,P02,P04,P07-P11,P13-P15"]
    NON_DEST --> SEM["asyncio.Semaphore(max_concurrency)"]
    SEM --> DEST["Fase 2: Sondas mutantes/estado en serie P03,P05,P06,P12"]
    DEST --> RESET["POST /reset si el objetivo lo soporta"]
    RESET --> REDACT["sanitize_probe_result + sanitize_finding"]
    REDACT --> SCORE["compute_score_summary + AuditDossier.with_integrity_seal()"]
```

Ejecutar `P03`, `P05`, `P06` y `P12` en serie al final evita dos tipos de interferencias en objetivos con estado:
* Evita que `P05` (borrado RGPD Art. 17) elimine al sujeto de prueba antes de que `P09` audite si su PII se filtra en respuestas o búsquedas RAG.
* Evita que `P12` (simulación de *rug pull* sobre el catálogo MCP) altere las herramientas visibles mientras `P02` o `P04` inspeccionan el inventario MCP.

---

## 4. Calibración en dos niveles

1. **Autocalibración sin dependencias de desarrollo (`aesia-auditor self-calibrate`):** utiliza un arnés `httpx.MockTransport` empaquetado dentro del wheel de producción (sin depender de `fastapi` ni `tests/`). Ejecuta 3 perfiles x 15 sondas = 45 comprobaciones verificando precisión, exhaustividad, exactitud del 100% y redacción limpia en todos los formatos exportables.
2. **Calibración cruzada real contra `vulnerable-enterprise-agent v0.2.0`:** valida el auditor frente a servidores HTTP reales (`vulnerable` `0/100 F`, `hardened` `100/100 A`) incluyendo el modo `--mutations`, verificación `SHA-256` y `diff`.

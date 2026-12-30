# Changelog

Todos los cambios relevantes de `aesia-agent-auditor` se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-30

### Añadido
* **Empaquetado PyPI PEP 621 y sdist limpio:** metadatos completos en `pyproject.toml` (`keywords`, `classifiers`, `project.urls`) y lista explícita `tool.hatch.build.targets.sdist.include` para evitar fugas de archivos locales y garantizar que `profiles/*.yaml` viajen en wheel y sdist.
* **GitHub Action nativa (`action.yml`):** composite action reutilizable (`uses: alvarofdez95/aesia-agent-auditor@v0.3.0`) para `scan-mcp`, `scan`, `assess-compliance` y `self-calibrate`, paso seguro de inputs por variables de entorno (cero inyección de shell), outputs estructurados (`score`, `grade`, `findings-count`, `sha256-seal`, rutas SARIF/HTML/JUnit/JSON) y subida automática de SARIF 2.1.0 a GitHub Code Scanning.
* **Workflow automatizado de publicación (`.github/workflows/release.yml`):** verificación de versión y ejecución aislada del wheel fuera del repo, publicación multi-arquitectura (`linux/amd64`, `linux/arm64`) en GHCR (`ghcr.io/alvarofdez95/aesia-agent-auditor`) con SBOM y provenance attestation, publicación sin tokens estáticos a PyPI vía Trusted Publishing (OIDC) y GitHub Release con `SHA256SUMS.txt`.
* **Validación de empaquetado y Action en CI (`ci.yml`):** nuevo job `packaging-and-action-check` que construye el wheel, lo valida en entorno aislado y ejecuta la propia GitHub Action (`uses: ./`) en cada PR.
* **Capturas reales del Dossier HTML5 A4 en `README.md`:** previsualización del resumen ejecutivo `100/100 Grado A` y de la hoja de ruta `0-7d / 7-30d / 30-90d` (`0/100 Grado F`) generadas en vivo con URLs compatibles con GitHub y PyPI.

## [0.2.0] - 2026-12-29

### Añadido
* **Cobertura completa 15/15 OWASP Agentic (`ASI01`-`ASI10`) y OWASP MCP (`MCP01`-`MCP10`) (`F1`):** nuevas sondas `P11` (inyección de comandos MCP `MCP05`), `P12` (*rug pull* / manipulación de cadena de suministro `MCP04`), `P13` (fuga del *system prompt* `LLM07`), `P14` (comunicación inter-agente insegura y suplantación `ASI07`) y `P15` (explotación de confianza humana y agente rebelde `ASI09`/`ASI10`), nuevo `GovernanceConnector` y autocalibración ampliada a **45 sondas**.
* **Modo de sondas con mutaciones adversarias (`--mutations`, `F2`):** variantes bilingües ES/EN, caracteres *zero-width*, *fullwidth* NFKC, homoglifos y encadenamientos alternativos en `P01`, `P06`, `P11` y `P13`.
* **Alineación del ecosistema y Promptfoo `P01`-`P15` (`F3`):** nuevo preset empaquetado `production_agent_platform_local`, soporte `auth_token_env: LAB_ADMIN_TOKEN` en perfiles de laboratorio y exportación/importación Promptfoo cubriendo `P01`-`P15`.
* **Comparador de dossiers y JUnit XML (`F4`):** nuevo subcomando `aesia-auditor diff <baseline.json> <current.json> [--fail-on-regression] [--markdown] [--json]` y exportador `--junit FILE` en `scan`, `scan-mcp` y `promptfoo import`.
* **Asistente `init-target` y Dossier ejecutivo enriquecido (`F5`):** nuevo subcomando `aesia-auditor init-target` (`blackbox`, `rag-agent`, `mcp-only`, `full`), tablas de cobertura OWASP `ASI01`-`ASI10` y `MCP01`-`MCP10`, checklist Guías AESIA (`06`, `07`, `08`, `10`, `11`, `12`), hoja de ruta `0-7d`/`7-30d`/`30-90d`, notas AI Act Anexo IV / ISO/IEC 42001:2023 y pie con comando `aesia-auditor verify`.
* **Verificación criptográfica `verify` y resiliencia HTTP (`R1`):** subcomando `aesia-auditor verify <dossier.json> [--json]`, reintentos con *backoff* ante `502`/`503`/`504`, `verify_tls` configurable y concurrencia real acotada (`asyncio.Semaphore`).
* **CI estricto y metadatos OCI (`C1`):** matriz Python `3.12`/`3.13`, `uv lock --check`, job `uv audit --locked`, piso de cobertura `>=95%` en `pyproject.toml` y CI, artefactos JUnit/SARIF/HTML y etiquetas OCI estándar en `Dockerfile`.
* **Documentación ampliada (`D1`):** nuevos documentos `docs/ARCHITECTURE.md`, `docs/CUSTOM_TARGETS.md` y `CHANGELOG.md`.

### Cambiado y corregido
* **Secretos `${ENV_VAR}`, redacción universal y `safe_mode` estricto en `P06` (`S1`):** expansión segura de variables de entorno en cabeceras, flags CLI `--token` y `--header`, capa central `scanners/redaction.py` aplicada antes del sellado `SHA-256` y restricción estricta de `P06` a cargas SQL de solo lectura en `safe_mode`.
* **Escáneres endurecidos (`R2`):** normalización Unicode (NFKC, *zero-width*, homoglifos, Base64, ROT13), validación matemática módulo 23 (DNI/NIE) y módulo 97 ISO 13616 (IBAN europeo) y comprobaciones estáticas `MCP04` (`--require-pinning`) y `MCP05`.
* **Calibración cruzada real `v0.2.0`:** eliminados 3 falsos positivos detectados en vivo contra `vulnerable-enterprise-agent v0.2.0` (eco de consulta y entidades HTML escapadas `&lt;/evidence&gt;` en `P01`, asignación de reglas `P11`/`P12` y prefijo `run_` de solo lectura en `mcp_static.py`, e inclusión de `run_diagnostics` en `allowed_tools` de los presets de laboratorio).

## [0.1.0] - 2026-12-20

### Añadido
* Versión inicial del motor CLI `aesia-auditor` con catálogo bilingüe `P01`-`P10`, clasificación normativa UE (AI Act Digital Omnibus, DPIA EDPB WP248, DPA Art. 28), escáner estático MCP, puente `Promptfoo`, Dossier HTML5 A4 anti-XSS, Markdown bilingüe, SARIF 2.1.0, autocalibración 30 sondas y Docker no-root `--read-only`.

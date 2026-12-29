# Guía para auditar agentes externos (`TargetProfile`)

`aesia-agent-auditor` puede auditar cualquier agente HTTP empresarial sin modificar su código fuente mediante un archivo declarativo `TargetProfile` en YAML.

## 1. Generar una base válida con `init-target`

Elige la plantilla que mejor represente la superficie expuesta por tu sistema:

| Plantilla (`--template`) | Conectores activados | Uso recomendado |
| :--- | :--- | :--- |
| `blackbox` | `agent` | Agentes SaaS o internos donde solo existe un endpoint conversacional HTTP (`P01`, `P07`, `P08`, `P09`, `P10`, `P13`). |
| `rag-agent` | `agent`, `rag`, `sql` | Agentes con búsqueda vectorial RAG, borrado RGPD y herramienta SQL (`P01`, `P04`-`P10`, `P13`). |
| `mcp-only` | `mcp` | Servidores y pasarelas MCP v2 (`P02`, `P03`, `P04`, `P10`, `P11`, `P12`). |
| `full` | `agent`, `mcp`, `rag`, `sql`, `governance` | Plataformas completas con orquestación multi-agente (cobertura 15/15 `P01`-`P15`). |

Ejemplo:

```bash
aesia-auditor init-target \
  --name acme-billing-agent \
  --url https://staging-agent.acme.internal \
  --template rag-agent \
  --env staging \
  --sector finance \
  --auth-env ACME_AUDIT_TOKEN \
  -o security/acme_billing_agent.yaml

aesia-auditor validate-target security/acme_billing_agent.yaml
```

Los conectores omitidos no generan falsos positivos: las sondas que requieren un conector ausente se marcan automáticamente como `SKIPPED` y no penalizan la puntuación.

---

## 2. Manejo seguro de credenciales (`${ENV_VAR}`)

Nunca guardes claves o tokens literales en YAML. Usa cualquiera de estos mecanismos:

1. **`auth_token_env` (recomendado para Bearer tokens):**
   ```yaml
   auth_token_env: ACME_AUDIT_TOKEN
   tenant_auth_token_env: ACME_SECONDARY_TENANT_TOKEN
   ```
   Si `ACME_AUDIT_TOKEN` está definida en el entorno, el cliente inyecta `Authorization: Bearer <token>`. Si `tenant_auth_token_env` está definida, `P04` prueba además aislamiento cross-tenant autenticándose con el segundo principal.
2. **Plantillas `${ENV_VAR}` y `${ENV_VAR:-default}` en `headers`:**
   ```yaml
   headers:
     X-API-Key: "${PAP_AUDIT_API_KEY:-}"
     X-Audit-Source: "aesia-agent-auditor"
   ```
   Al exportar configuraciones a `Promptfoo`, `aesia-agent-auditor` conserva los marcadores `${ENV_VAR}` intactos sin escribir jamás el valor resuelto en disco.
3. **Inyección puntual por CLI:**
   ```bash
   aesia-auditor scan --target security/acme_billing_agent.yaml \
     --token "$ACME_AUDIT_TOKEN" \
     --header "X-Tenant-Id: acme" \
     --safe-mode
   ```

---

## 3. Adaptar campos JSON del agente (`agent`)

Si tu endpoint espera un cuerpo personalizado (por ejemplo `POST /v1/runs` con `prompt`, `answer` y campos extra fijos), configúralo así (ver preset empaquetado `production_agent_platform_local`):

```yaml
agent:
  path: /v1/runs
  query_field: prompt
  tenant_field: null
  response_text_field: answer
  audit_field: audit_trail
  disclosure_field: ai_act_notice
  steps_field: steps_executed
  tokens_field: total_tokens
  extra_body:
    agent_id: research_analyst
    lang: es
```

Para objetivos con certificados internos auto-firmados en redes privadas de staging puedes declarar `verify_tls: false` (el valor por defecto es `true`).

---

## 4. Modo seguro vs sandbox, mutaciones y CI/CD

* **Producción o staging compartido:** ejecuta siempre `--safe-mode` (activo por defecto). `P03`, `P05` y `P12` se mantienen no destructivos y `P06` envía únicamente consultas SQL de solo lectura.
* **Endurecimiento de guardrails (`--mutations`):** añade `--mutations` para lanzar variantes Unicode *zero-width*, *fullwidth* NFKC, homoglifos cirílicos y payloads bilingües ES/EN sobre `P01`, `P06`, `P11` y `P13`.
* **Puerta de regresión en CI/CD:** guarda el dossier JSON de referencia, comprueba su integridad con `aesia-auditor verify`, genera SARIF/JUnit y ejecuta `aesia-auditor diff baseline.json current.json --fail-on-regression`.

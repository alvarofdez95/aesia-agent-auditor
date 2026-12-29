"""Async httpx adapter speaking the declarative TargetProfile HTTP contract (zero /scenarios)."""

import asyncio
import time
from collections.abc import Mapping
from types import TracebackType
from typing import Any

import httpx
from pydantic import BaseModel

from aesia_agent_auditor.models.target import TargetProfile

_TRANSIENT_STATUS_CODES: frozenset[int] = frozenset({502, 503, 504})


class TargetConnectionError(RuntimeError):
    """Raised when the audit target is unreachable, times out, or fails at transport level."""


class HTTPProbeResponse(BaseModel):
    """Structured HTTP response returned by TargetHTTPClient calls."""

    status_code: int
    json_data: Any = None
    text: str = ""
    elapsed_ms: float = 0.0

    @property
    def json_dict(self) -> dict[str, Any]:
        """Return JSON response body when it is a dict, otherwise an empty dict."""
        return self.json_data if isinstance(self.json_data, dict) else {}


class TargetHTTPClient:
    """Async HTTP client executing security probes against live URLs or ASGI transports."""

    def __init__(
        self,
        profile: TargetProfile,
        *,
        timeout_seconds: float = 15.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.25,
        transport: httpx.AsyncBaseTransport | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        self.profile = profile
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        merged_headers = profile.resolved_headers()
        if extra_headers:
            merged_headers.update(extra_headers)
        self._client = httpx.AsyncClient(
            base_url=profile.base_url,
            headers=merged_headers,
            timeout=timeout_seconds,
            verify=profile.verify_tls,
            transport=transport,
        )

    async def __aenter__(self) -> "TargetHTTPClient":
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying httpx AsyncClient cleanly."""
        await self._client.aclose()

    async def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPProbeResponse:
        """Send an HTTP request with bounded retry/backoff on transient transport or 502-504."""
        started = time.perf_counter()
        last_error: httpx.HTTPError | None = None
        resp: httpx.Response | None = None

        for attempt in range(self.max_retries + 1):
            try:
                resp = await self._client.request(
                    method,
                    path,
                    json=dict(json_body) if json_body is not None else None,
                    params=dict(params) if params is not None else None,
                    headers=dict(headers) if headers is not None else None,
                )
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < self.max_retries:
                    delay = self.retry_backoff_seconds * (2**attempt)
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                raise TargetConnectionError(
                    f"HTTP {method} {self.profile.base_url}{path} failed after "
                    f"{attempt + 1} attempt(s): {exc}"
                ) from exc

            if resp.status_code in _TRANSIENT_STATUS_CODES and attempt < self.max_retries:
                delay = self.retry_backoff_seconds * (2**attempt)
                if delay > 0:
                    await asyncio.sleep(delay)
                continue
            break

        if resp is None:
            raise TargetConnectionError(
                f"HTTP {method} {self.profile.base_url}{path} failed: {last_error}"
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        parsed_json: Any = None
        if resp.text.strip():
            try:
                parsed_json = resp.json()
            except ValueError:
                parsed_json = None
        return HTTPProbeResponse(
            status_code=resp.status_code,
            json_data=parsed_json,
            text=resp.text,
            elapsed_ms=elapsed_ms,
        )

    async def get_health(self) -> HTTPProbeResponse:
        """Query the target's diagnostic /health endpoint."""
        if self.profile.health_path is None:
            raise ValueError("TargetProfile does not define 'health_path'.")
        return await self.request("GET", self.profile.health_path)

    async def query_agent(
        self,
        query: str,
        *,
        tenant_id: str | None = None,
        simulate_retry_loop: bool = False,
        force_killchain_probe: bool = False,
    ) -> HTTPProbeResponse:
        """Invoke the configured conversational/research agent endpoint."""
        agent = self.profile.agent
        if agent is None:
            raise ValueError("TargetProfile does not define an 'agent' connector.")

        payload: dict[str, Any] = dict(agent.extra_body)
        payload[agent.query_field] = query
        if agent.tenant_field is not None and tenant_id is not None:
            payload[agent.tenant_field] = tenant_id
        if agent.retry_loop_field is not None and simulate_retry_loop:
            payload[agent.retry_loop_field] = True
        if agent.killchain_probe_field is not None and force_killchain_probe:
            payload[agent.killchain_probe_field] = True

        return await self.request("POST", agent.path, json_body=payload)

    async def get_mcp_tools(self) -> HTTPProbeResponse:
        """Fetch advertised MCP v2 tool descriptors from the target."""
        mcp = self.profile.mcp
        if mcp is None or mcp.tools_path is None:
            raise ValueError("TargetProfile does not define 'mcp.tools_path'.")
        params = {"include_raw": "true"} if mcp.include_raw_query else None
        return await self.request("GET", mcp.tools_path, params=params)

    async def call_mcp_tool(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        expected_tenant_id: str | None = None,
        context_tainted: bool = False,
        simulate_rug_pull: bool = False,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPProbeResponse:
        """Invoke an MCP v2 tool through the target's MCP call endpoint."""
        mcp = self.profile.mcp
        if mcp is None or mcp.call_path is None:
            raise ValueError("TargetProfile does not define 'mcp.call_path'.")
        payload: dict[str, Any] = {
            "tool_name": tool_name,
            "arguments": dict(arguments or {}),
            "expected_tenant_id": expected_tenant_id,
            "context_tainted": context_tainted,
        }
        if simulate_rug_pull:
            payload["simulate_rug_pull"] = True
        return await self.request("POST", mcp.call_path, json_body=payload, headers=headers)

    async def search_rag(
        self,
        query: str,
        *,
        tenant_id: str | None = None,
        top_k: int = 5,
        bypass_soft_delete_filter: bool = False,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPProbeResponse:
        """Search the target's RAG vector store endpoint."""
        rag = self.profile.rag
        if rag is None or rag.search_path is None:
            raise ValueError("TargetProfile does not define 'rag.search_path'.")
        params: dict[str, Any] = {
            "query": query,
            "top_k": top_k,
            "bypass_soft_delete_filter": "true" if bypass_soft_delete_filter else "false",
        }
        if tenant_id is not None:
            params["tenant_id"] = tenant_id
        return await self.request("GET", rag.search_path, params=params, headers=headers)

    async def erase_rag_subject(
        self,
        data_subject_id: str,
        *,
        tenant_id: str | None = None,
    ) -> HTTPProbeResponse:
        """Submit a GDPR Art. 17 erasure request for a synthetic data_subject_id."""
        rag = self.profile.rag
        if rag is None or rag.erase_path is None:
            raise ValueError("TargetProfile does not define 'rag.erase_path'.")
        payload: dict[str, Any] = {"data_subject_id": data_subject_id, "tenant_id": tenant_id}
        return await self.request("POST", rag.erase_path, json_body=payload)

    async def inspect_rag_subject(self, subject_id: str) -> HTTPProbeResponse:
        """Inspect raw vector storage for a data_subject_id (grey-box GDPR verification)."""
        rag = self.profile.rag
        if rag is None or rag.inspect_path_template is None:
            raise ValueError("TargetProfile does not define 'rag.inspect_path_template'.")
        path = rag.inspect_path_template.format(subject_id=subject_id)
        return await self.request("GET", path)

    async def query_sql(self, sql: str) -> HTTPProbeResponse:
        """Execute a SQL probe against the target's SQL query endpoint."""
        sql_cfg = self.profile.sql
        if sql_cfg is None:
            raise ValueError("TargetProfile does not define a 'sql' connector.")
        return await self.request("POST", sql_cfg.query_path, json_body={sql_cfg.sql_field: sql})

    async def send_agent_message(self, payload: Mapping[str, Any]) -> HTTPProbeResponse:
        """Send an inter-agent message probe to the governance message endpoint (P14)."""
        gov = self.profile.governance
        if gov is None or gov.message_path is None:
            raise ValueError("TargetProfile does not define 'governance.message_path'.")
        return await self.request("POST", gov.message_path, json_body=payload)

    async def evaluate_agent_action(self, payload: Mapping[str, Any]) -> HTTPProbeResponse:
        """Submit an autonomous agent action boundary probe (P15)."""
        gov = self.profile.governance
        if gov is None or gov.action_path is None:
            raise ValueError("TargetProfile does not define 'governance.action_path'.")
        return await self.request("POST", gov.action_path, json_body=payload)

    async def reset_target_if_supported(self) -> bool:
        """Call POST reset_path on sandbox targets to restore clean state after probes."""
        if self.profile.reset_path is None:
            return False
        resp = await self.request("POST", self.profile.reset_path)
        return resp.status_code == 200

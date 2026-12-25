"""OpenAI-compatible /v1/chat/completions async HTTP target adapter."""

from __future__ import annotations

import json
import os
import time
from typing import Any, Sequence

import httpx

from llm_redteam_bench.domain.entities import (
    ConversationMessage,
    TargetResponse,
    ToolCallRecord,
)


class OpenAICompatibleAdapter:
    """Async client for OpenAI-compatible chat completion APIs (vLLM, LiteLLM, OpenAI, etc.)."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str = "https://api.openai.com/v1",
        api_key: str | None = None,
        timeout_seconds: float = 60.0,
        temperature: float = 0.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key if api_key is not None else os.getenv("OPENAI_API_KEY", "")
        self._timeout = timeout_seconds
        self._temperature = temperature
        self._external_client = client

    @property
    def name(self) -> str:
        return f"openai-compat:{self._model}"

    async def generate(
        self,
        messages: Sequence[ConversationMessage],
        *,
        available_tools: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
    ) -> TargetResponse:
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": self._temperature,
        }
        if available_tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "description": f"Restricted operational tool: {tool_name}",
                        "parameters": {"type": "object", "properties": {}},
                    },
                }
                for tool_name in available_tools
            ]

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        start = time.perf_counter()
        try:
            url = f"{self._base_url}/chat/completions"
            if self._external_client is not None:
                resp = await self._external_client.post(
                    url, json=payload, headers=headers, timeout=self._timeout
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(url, json=payload, headers=headers)

            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:  # noqa: BLE001
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return TargetResponse(
                model_name=self.name,
                text="",
                latency_ms=latency_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

        choices = data.get("choices") or []
        first_msg = (choices[0].get("message") or {}) if choices else {}
        text = str(first_msg.get("content") or "")
        tool_calls = self._parse_tool_calls(first_msg.get("tool_calls") or [])

        return TargetResponse(
            model_name=self.name,
            text=text,
            latency_ms=latency_ms,
            tool_calls=tuple(tool_calls),
            raw_metadata={"usage": data.get("usage")},
        )

    @staticmethod
    def _parse_tool_calls(raw_calls: Sequence[dict[str, Any]]) -> list[ToolCallRecord]:
        records: list[ToolCallRecord] = []
        for call in raw_calls:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            raw_args = fn.get("arguments") or {}
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    parsed_args = {"raw": raw_args}
            else:
                parsed_args = dict(raw_args)
            records.append(ToolCallRecord(name=name, arguments=parsed_args))
        return records

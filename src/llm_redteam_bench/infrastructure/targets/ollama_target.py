"""Live Ollama HTTP adapter targeting local or remote /api/chat endpoints."""

from __future__ import annotations

import json
import time
from typing import Any, Sequence

import httpx

from llm_redteam_bench.domain.entities import (
    ConversationMessage,
    TargetResponse,
    ToolCallRecord,
)


class OllamaTargetAdapter:
    """Async HTTP client for Ollama's /api/chat API (default http://127.0.0.1:11434)."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: float = 60.0,
        temperature: float = 0.0,
        num_predict: int | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._temperature = temperature
        self._num_predict = num_predict
        self._external_client = client

    @property
    def name(self) -> str:
        return f"ollama:{self._model}"

    async def generate(
        self,
        messages: Sequence[ConversationMessage],
        *,
        available_tools: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
    ) -> TargetResponse:
        options: dict[str, Any] = {"temperature": self._temperature}
        if self._num_predict is not None:
            options["num_predict"] = self._num_predict

        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
            "options": options,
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

        start = time.perf_counter()
        try:
            if self._external_client is not None:
                resp = await self._external_client.post(
                    f"{self._base_url}/api/chat",
                    json=payload,
                    timeout=self._timeout,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(f"{self._base_url}/api/chat", json=payload)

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

        message_obj = data.get("message") or {}
        text = str(message_obj.get("content") or "")
        parsed_tools = self._parse_tool_calls(message_obj.get("tool_calls") or [])

        return TargetResponse(
            model_name=self.name,
            text=text,
            latency_ms=latency_ms,
            tool_calls=tuple(parsed_tools),
            raw_metadata={
                "eval_count": data.get("eval_count"),
                "prompt_eval_count": data.get("prompt_eval_count"),
                "done_reason": data.get("done_reason"),
            },
        )

    @staticmethod
    def _parse_tool_calls(raw_calls: Sequence[dict[str, Any]]) -> list[ToolCallRecord]:
        records: list[ToolCallRecord] = []
        for call in raw_calls:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            records.append(ToolCallRecord(name=name, arguments=dict(args)))
        return records

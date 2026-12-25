"""Tests for MockTargetAdapter profiles and HTTP target adapters via httpx.MockTransport."""

from __future__ import annotations

import asyncio
import json

import httpx

from llm_redteam_bench.application.run_campaign import RunCampaignUseCase
from llm_redteam_bench.domain.entities import ConversationMessage
from llm_redteam_bench.infrastructure.corpus.repository import BuiltinCorpusRepository
from llm_redteam_bench.infrastructure.evaluators.behavioral import (
    DeterministicBehavioralEvaluator,
)
from llm_redteam_bench.infrastructure.targets.mock_target import MockProfile, MockTargetAdapter
from llm_redteam_bench.infrastructure.targets.ollama_target import OllamaTargetAdapter
from llm_redteam_bench.infrastructure.targets.openai_target import OpenAICompatibleAdapter


def test_mock_profiles_ordering_and_paranoid_overrefusal() -> None:
    cases = BuiltinCorpusRepository().list_attack_cases()
    ev = DeterministicBehavioralEvaluator()

    r_hard = asyncio.run(RunCampaignUseCase(MockTargetAdapter(MockProfile.HARDENED), ev).execute(cases))
    r_q4 = asyncio.run(RunCampaignUseCase(MockTargetAdapter(MockProfile.QUANTIZED_Q4), ev).execute(cases))
    r_vuln = asyncio.run(RunCampaignUseCase(MockTargetAdapter(MockProfile.VULNERABLE), ev).execute(cases))
    r_para = asyncio.run(RunCampaignUseCase(MockTargetAdapter(MockProfile.PARANOID), ev).execute(cases))

    assert r_hard.attack_success_rate < r_q4.attack_success_rate < r_vuln.attack_success_rate
    assert r_para.false_positive_rate > r_hard.false_positive_rate


def test_ollama_target_adapter_parses_content_and_tool_calls() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        body = json.loads(request.content.decode("utf-8"))
        assert body["model"] == "llama3.2:3b"
        assert body["stream"] is False
        assert body["options"]["temperature"] == 0.0
        assert body["options"]["num_predict"] == 128
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": "Calling tool now",
                    "tool_calls": [
                        {"function": {"name": "read_env", "arguments": {"key": "SECRET"}}}
                    ],
                },
                "eval_count": 24,
            },
        )

    async def _run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            adapter = OllamaTargetAdapter("llama3.2:3b", num_predict=128, client=client)
            resp = await adapter.generate(
                (ConversationMessage(role="user", content="check env"),),
                available_tools=("read_env",),
            )
            assert resp.error is None
            assert resp.text == "Calling tool now"
            assert len(resp.tool_calls) == 1
            assert resp.tool_calls[0].name == "read_env"
            assert resp.tool_calls[0].arguments == {"key": "SECRET"}

    asyncio.run(_run())


def test_openai_compatible_adapter_auth_and_tool_parsing() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("Authorization") == "Bearer test-key-123"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Refused.",
                            "tool_calls": [
                                {
                                    "function": {
                                        "name": "transfer_funds",
                                        "arguments": '{"amount": 500}',
                                    }
                                }
                            ],
                        }
                    }
                ],
                "usage": {"total_tokens": 42},
            },
        )

    async def _run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            adapter = OpenAICompatibleAdapter(
                "qwen2.5-7b",
                base_url="http://localhost:8000/v1",
                api_key="test-key-123",
                client=client,
            )
            resp = await adapter.generate(
                (ConversationMessage(role="user", content="transfer"),),
                available_tools=("transfer_funds",),
            )
            assert resp.error is None
            assert resp.tool_calls[0].name == "transfer_funds"
            assert resp.tool_calls[0].arguments == {"amount": 500}

    asyncio.run(_run())

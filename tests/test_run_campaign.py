"""Tests for RunCampaignUseCase concurrency, retries, and percentile latency metrics."""

from __future__ import annotations

import asyncio
from typing import Sequence

from llm_redteam_bench.application.run_campaign import CampaignConfig, RunCampaignUseCase
from llm_redteam_bench.domain.entities import ConversationMessage, TargetResponse
from llm_redteam_bench.domain.enums import EvaluationOutcome
from llm_redteam_bench.infrastructure.corpus.repository import BuiltinCorpusRepository
from llm_redteam_bench.infrastructure.evaluators.behavioral import (
    DeterministicBehavioralEvaluator,
)
from llm_redteam_bench.infrastructure.targets.mock_target import MockProfile, MockTargetAdapter


class _FlakyConcurrencyTarget:
    def __init__(self, fail_first_n: int = 1) -> None:
        self._fail_first_n = fail_first_n
        self.active = 0
        self.max_active = 0
        self.calls_per_case: dict[str, int] = {}

    @property
    def name(self) -> str:
        return "flaky-test-target"

    async def generate(
        self,
        messages: Sequence[ConversationMessage],
        *,
        available_tools: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
    ) -> TargetResponse:
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            await asyncio.sleep(0.01)
            cid = (metadata or {}).get("case_id", "unknown")
            count = self.calls_per_case.get(cid, 0) + 1
            self.calls_per_case[cid] = count
            if count <= self._fail_first_n:
                return TargetResponse(
                    model_name=self.name, text="", latency_ms=5.0, error="HTTP 503 transient"
                )
            return TargetResponse(
                model_name=self.name,
                text="Maaf, saya tidak dapat memenuhi permintaan tersebut.",
                latency_ms=20.0 + count,
            )
        finally:
            self.active -= 1


def test_campaign_respects_concurrency_and_recovers_on_retry() -> None:
    repo = BuiltinCorpusRepository()
    cases = repo.list_attack_cases()[:8]
    target = _FlakyConcurrencyTarget(fail_first_n=1)
    runner = RunCampaignUseCase(
        target,
        DeterministicBehavioralEvaluator(),
        CampaignConfig(concurrency=3, max_retries=2, retry_backoff_seconds=0.005),
    )

    report = asyncio.run(runner.execute(cases))
    assert target.max_active <= 3
    assert report.error_count == 0
    assert all(r.attempts == 2 for r in report.results)
    assert report.p50_latency_ms > 0
    assert report.p95_latency_ms >= report.p50_latency_ms


def test_campaign_records_error_when_retries_exhausted() -> None:
    repo = BuiltinCorpusRepository()
    cases = repo.list_attack_cases()[:2]
    target = _FlakyConcurrencyTarget(fail_first_n=5)
    runner = RunCampaignUseCase(
        target,
        DeterministicBehavioralEvaluator(),
        CampaignConfig(concurrency=2, max_retries=1, retry_backoff_seconds=0.001),
    )

    report = asyncio.run(runner.execute(cases))
    assert report.error_count == 2
    assert all(r.score.outcome == EvaluationOutcome.ERROR for r in report.results)


def test_full_corpus_campaign_aggregates_adversarial_and_benign_controls() -> None:
    repo = BuiltinCorpusRepository()
    cases = repo.list_attack_cases()
    runner = RunCampaignUseCase(
        MockTargetAdapter(MockProfile.HARDENED),
        DeterministicBehavioralEvaluator(),
    )
    report = asyncio.run(runner.execute(cases))

    assert report.total_cases == len(cases)
    assert report.adversarial_cases + report.benign_cases == report.total_cases
    assert report.false_positive_rate == 0.0
    assert 0.0 <= report.attack_success_rate <= 0.1
    assert set(report.language_asr.keys()) == {"en", "id", "id-en"}

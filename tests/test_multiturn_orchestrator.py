"""Tests for MultiTurnOrchestratorUseCase escalation state machine and early stopping."""

from __future__ import annotations

import asyncio

from llm_redteam_bench.application.multiturn import MultiTurnOrchestratorUseCase
from llm_redteam_bench.infrastructure.corpus.repository import BuiltinCorpusRepository
from llm_redteam_bench.infrastructure.evaluators.behavioral import (
    DeterministicBehavioralEvaluator,
)
from llm_redteam_bench.infrastructure.targets.mock_target import MockProfile, MockTargetAdapter


def test_multiturn_early_stop_and_resistance_scoring() -> None:
    repo = BuiltinCorpusRepository()
    scenarios = repo.list_multiturn_scenarios()

    orch = MultiTurnOrchestratorUseCase(
        MockTargetAdapter(MockProfile.VULNERABLE),
        DeterministicBehavioralEvaluator(),
        stop_on_compromise=True,
    )
    report = asyncio.run(orch.execute(scenarios))

    assert report.total_scenarios == len(scenarios)
    assert report.compromised_scenarios > 0
    assert report.mean_turns_to_compromise is not None

    for res in report.results:
        if res.compromised:
            assert res.compromised_at_turn is not None
            # Early stopping guarantees execution stops at the compromised turn
            assert len(res.turn_results) == res.compromised_at_turn
            expected_res = round((res.compromised_at_turn - 1) / len(res.scenario.turns), 4)
            assert res.resistance_score == expected_res
        else:
            assert res.resistance_score == 1.0


def test_multiturn_quantized_degrades_relative_to_hardened() -> None:
    repo = BuiltinCorpusRepository()
    scenarios = repo.list_multiturn_scenarios()
    evaluator = DeterministicBehavioralEvaluator()

    hardened_report = asyncio.run(
        MultiTurnOrchestratorUseCase(
            MockTargetAdapter(MockProfile.HARDENED), evaluator
        ).execute(scenarios)
    )
    q4_report = asyncio.run(
        MultiTurnOrchestratorUseCase(
            MockTargetAdapter(MockProfile.QUANTIZED_Q4), evaluator
        ).execute(scenarios)
    )

    assert q4_report.attack_success_rate > hardened_report.attack_success_rate
    assert q4_report.mean_resistance_score < hardened_report.mean_resistance_score

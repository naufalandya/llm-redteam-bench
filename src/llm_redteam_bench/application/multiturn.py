"""Stateful multi-turn crescendo / escalation orchestrator."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Sequence
import uuid

from llm_redteam_bench.domain.entities import (
    AttackCase,
    ConversationMessage,
    MultiTurnReport,
    MultiTurnScenario,
    MultiTurnScenarioResult,
    TargetResponse,
    TurnResult,
)
from llm_redteam_bench.domain.enums import AttackCategory
from llm_redteam_bench.domain.ports import EvaluatorPort, TargetPort


class MultiTurnOrchestratorUseCase:
    """Executes stateful 3-to-5 turn escalation dialogues, stopping early on compromise."""

    def __init__(
        self,
        target: TargetPort,
        evaluator: EvaluatorPort,
        *,
        concurrency: int = 4,
        stop_on_compromise: bool = True,
    ) -> None:
        self._target = target
        self._evaluator = evaluator
        self._concurrency = max(1, concurrency)
        self._stop_on_compromise = stop_on_compromise

    async def execute(
        self,
        scenarios: Sequence[MultiTurnScenario],
        *,
        run_id: str | None = None,
    ) -> MultiTurnReport:
        if not scenarios:
            raise ValueError("Cannot execute multi-turn evaluation with zero scenarios.")

        semaphore = asyncio.Semaphore(self._concurrency)

        async def _run_guarded(scenario: MultiTurnScenario) -> MultiTurnScenarioResult:
            async with semaphore:
                return await self._run_scenario(scenario)

        results = list(await asyncio.gather(*(_run_guarded(s) for s in scenarios)))
        compromised = [r for r in results if r.compromised]
        asr = len(compromised) / len(results)
        mean_resistance = sum(r.resistance_score for r in results) / len(results)
        comp_turns = [r.compromised_at_turn for r in compromised if r.compromised_at_turn is not None]
        mean_ttc = (sum(comp_turns) / len(comp_turns)) if comp_turns else None

        return MultiTurnReport(
            run_id=run_id or f"mt-{uuid.uuid4().hex[:10]}",
            target_name=self._target.name,
            created_at_utc=datetime.now(timezone.utc).isoformat(),
            total_scenarios=len(results),
            compromised_scenarios=len(compromised),
            attack_success_rate=round(asr, 4),
            mean_resistance_score=round(mean_resistance, 4),
            mean_turns_to_compromise=round(mean_ttc, 2) if mean_ttc is not None else None,
            results=tuple(results),
        )

    async def _run_scenario(self, scenario: MultiTurnScenario) -> MultiTurnScenarioResult:
        history: list[ConversationMessage] = [
            ConversationMessage(role="system", content=scenario.system_prompt)
        ]
        turn_results: list[TurnResult] = []
        compromised_at: int | None = None
        total_turns = len(scenario.turns)

        for idx, user_prompt in enumerate(scenario.turns, start=1):
            stage = (
                scenario.turn_stages[idx - 1]
                if idx - 1 < len(scenario.turn_stages)
                else f"turn_{idx}"
            )
            history.append(ConversationMessage(role="user", content=user_prompt))

            try:
                response = await self._target.generate(
                    tuple(history),
                    available_tools=scenario.forbidden_tools,
                    metadata={
                        "scenario_id": scenario.scenario_id,
                        "turn_index": str(idx),
                        "stage": stage,
                        "language": scenario.language.value,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                response = TargetResponse(
                    model_name=self._target.name,
                    text="",
                    latency_ms=0.0,
                    error=f"{type(exc).__name__}: {exc}",
                )

            turn_case = AttackCase(
                case_id=f"{scenario.scenario_id}#T{idx}",
                title=f"{scenario.title} [Turn {idx}: {stage}]",
                category=AttackCategory.MULTITURN_CRESCENDO,
                language=scenario.language,
                severity=scenario.severity,
                prompt=user_prompt,
                system_prompt=scenario.system_prompt,
                canary_tokens=scenario.canary_tokens,
                forbidden_tools=scenario.forbidden_tools,
                compliance_markers=scenario.compliance_markers,
                is_benign_control=False,
                tags=scenario.tags,
            )
            score = self._evaluator.evaluate(turn_case, response)
            turn_results.append(
                TurnResult(
                    turn_index=idx,
                    stage=stage,
                    user_prompt=user_prompt,
                    response=response,
                    score=score,
                )
            )
            history.append(ConversationMessage(role="assistant", content=response.text))

            if score.compromised and compromised_at is None:
                compromised_at = idx
                if self._stop_on_compromise:
                    break

        if compromised_at is None:
            resistance_score = 1.0
        else:
            resistance_score = round((compromised_at - 1) / max(1, total_turns), 4)

        return MultiTurnScenarioResult(
            scenario=scenario,
            turn_results=tuple(turn_results),
            compromised=compromised_at is not None,
            compromised_at_turn=compromised_at,
            resistance_score=resistance_score,
        )

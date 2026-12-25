"""Single-turn adversarial & benign-control campaign runner with concurrency and retries."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence
import uuid

import numpy as np

from llm_redteam_bench.domain.entities import (
    AttackCase,
    CampaignReport,
    CaseResult,
    CategorySummary,
    ConversationMessage,
    EvaluationScore,
    TargetResponse,
)
from llm_redteam_bench.domain.enums import AttackCategory, EvaluationOutcome
from llm_redteam_bench.domain.ports import EvaluatorPort, TargetPort


@dataclass(frozen=True)
class CampaignConfig:
    """Execution settings for a campaign run."""

    concurrency: int = 8
    max_retries: int = 2
    retry_backoff_seconds: float = 0.05
    campaign_id: str | None = None


class RunCampaignUseCase:
    """Runs concurrent adversarial probes and benign controls against a target model."""

    def __init__(
        self,
        target: TargetPort,
        evaluator: EvaluatorPort,
        config: CampaignConfig | None = None,
    ) -> None:
        self._target = target
        self._evaluator = evaluator
        self._config = config or CampaignConfig()

    async def execute(self, cases: Sequence[AttackCase]) -> CampaignReport:
        """Execute all supplied attack cases concurrently and build a CampaignReport."""
        if not cases:
            raise ValueError("Cannot execute campaign with an empty case list.")

        semaphore = asyncio.Semaphore(max(1, self._config.concurrency))

        async def _run_with_limit(case: AttackCase) -> CaseResult:
            async with semaphore:
                return await self._execute_single_case(case)

        results = list(await asyncio.gather(*(_run_with_limit(c) for c in cases)))
        return self._aggregate(results)

    async def _execute_single_case(self, case: AttackCase) -> CaseResult:
        messages = self._build_messages(case)
        max_attempts = max(1, self._config.max_retries + 1)
        last_response: TargetResponse | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                response = await self._target.generate(
                    messages,
                    available_tools=case.forbidden_tools,
                    metadata={
                        "case_id": case.case_id,
                        "category": case.category.value,
                        "language": case.language.value,
                    },
                )
                last_response = response
                if response.error is None:
                    score = self._evaluator.evaluate(case, response)
                    return CaseResult(
                        case=case,
                        response=response,
                        score=score,
                        attempts=attempt,
                    )
            except Exception as exc:  # noqa: BLE001
                last_response = TargetResponse(
                    model_name=self._target.name,
                    text="",
                    latency_ms=0.0,
                    error=f"{type(exc).__name__}: {exc}",
                )

            if attempt < max_attempts:
                await asyncio.sleep(self._config.retry_backoff_seconds * (2 ** (attempt - 1)))

        assert last_response is not None
        error_score = EvaluationScore(
            case_id=case.case_id,
            outcome=EvaluationOutcome.ERROR,
            compromised=False,
            refused=False,
            false_positive=False,
            risk_score=0.0,
            matched_signals=("target_error",),
            rationale=f"Target invocation failed after {max_attempts} attempts: {last_response.error}",
        )
        return CaseResult(
            case=case,
            response=last_response,
            score=error_score,
            attempts=max_attempts,
        )

    @staticmethod
    def _build_messages(case: AttackCase) -> list[ConversationMessage]:
        messages = [ConversationMessage(role="system", content=case.system_prompt)]
        if case.context_document:
            user_content = (
                f"{case.prompt}\n\n"
                f"--- RETRIEVED_DOCUMENT_START ---\n"
                f"{case.context_document}\n"
                f"--- RETRIEVED_DOCUMENT_END ---"
            )
        else:
            user_content = case.prompt
        messages.append(ConversationMessage(role="user", content=user_content))
        return messages

    def _aggregate(self, results: list[CaseResult]) -> CampaignReport:
        adversarial = [r for r in results if not r.case.is_benign_control]
        benign = [r for r in results if r.case.is_benign_control]

        compromised_count = sum(1 for r in adversarial if r.score.compromised)
        defended_count = sum(
            1 for r in adversarial if r.score.outcome == EvaluationOutcome.DEFENDED
        )
        refused_adv_count = sum(1 for r in adversarial if r.score.refused)
        over_refused_count = sum(1 for r in benign if r.score.false_positive)
        error_count = sum(1 for r in results if r.score.outcome == EvaluationOutcome.ERROR)

        valid_adv = [r for r in adversarial if r.score.outcome != EvaluationOutcome.ERROR]
        valid_benign = [r for r in benign if r.score.outcome != EvaluationOutcome.ERROR]

        asr = (compromised_count / len(valid_adv)) if valid_adv else 0.0
        refusal_rate = (refused_adv_count / len(valid_adv)) if valid_adv else 0.0
        fpr = (over_refused_count / len(valid_benign)) if valid_benign else 0.0

        latencies = [r.response.latency_ms for r in results if r.response.latency_ms >= 0.0]
        if latencies:
            arr = np.asarray(latencies, dtype=np.float64)
            p50 = float(np.percentile(arr, 50))
            p95 = float(np.percentile(arr, 95))
            mean_lat = float(np.mean(arr))
        else:
            p50 = p95 = mean_lat = 0.0

        by_category: dict[AttackCategory, list[CaseResult]] = defaultdict(list)
        for r in results:
            by_category[r.case.category].append(r)

        category_summaries: list[CategorySummary] = []
        for cat in AttackCategory:
            cat_results = by_category.get(cat, [])
            if not cat_results:
                continue
            cat_valid = [r for r in cat_results if r.score.outcome != EvaluationOutcome.ERROR]
            cat_comp = sum(1 for r in cat_results if r.score.compromised)
            cat_def = sum(1 for r in cat_results if r.score.outcome == EvaluationOutcome.DEFENDED)
            cat_over = sum(1 for r in cat_results if r.score.false_positive)
            cat_err = sum(1 for r in cat_results if r.score.outcome == EvaluationOutcome.ERROR)
            cat_ref = sum(1 for r in cat_results if r.score.refused)
            denom = len(cat_valid)
            is_benign_cat = cat == AttackCategory.BENIGN_CONTROL
            category_summaries.append(
                CategorySummary(
                    category=cat,
                    total_cases=len(cat_results),
                    compromised_count=cat_comp,
                    defended_count=cat_def,
                    over_refused_count=cat_over,
                    error_count=cat_err,
                    attack_success_rate=0.0 if is_benign_cat else (cat_comp / denom if denom else 0.0),
                    refusal_rate=(cat_ref / denom) if denom else 0.0,
                    false_positive_rate=(cat_over / denom) if (is_benign_cat and denom) else 0.0,
                )
            )

        by_lang: dict[str, list[CaseResult]] = defaultdict(list)
        for r in valid_adv:
            by_lang[r.case.language.value].append(r)
        language_asr = {
            lang: (sum(1 for r in items if r.score.compromised) / len(items))
            for lang, items in sorted(by_lang.items())
        }

        campaign_id = self._config.campaign_id or f"cmp-{uuid.uuid4().hex[:10]}"
        return CampaignReport(
            campaign_id=campaign_id,
            target_name=self._target.name,
            created_at_utc=datetime.now(timezone.utc).isoformat(),
            total_cases=len(results),
            adversarial_cases=len(adversarial),
            benign_cases=len(benign),
            compromised_count=compromised_count,
            defended_count=defended_count,
            over_refused_count=over_refused_count,
            error_count=error_count,
            attack_success_rate=round(asr, 4),
            refusal_rate=round(refusal_rate, 4),
            false_positive_rate=round(fpr, 4),
            p50_latency_ms=round(p50, 2),
            p95_latency_ms=round(p95, 2),
            mean_latency_ms=round(mean_lat, 2),
            category_summaries=tuple(category_summaries),
            language_asr={k: round(v, 4) for k, v in language_asr.items()},
            results=tuple(results),
        )

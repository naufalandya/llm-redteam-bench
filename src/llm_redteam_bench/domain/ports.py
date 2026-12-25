"""Abstract ports (Protocol interfaces) owned by the pure domain layer."""

from __future__ import annotations

from typing import Protocol, Sequence

from llm_redteam_bench.domain.entities import (
    AttackCase,
    ConversationMessage,
    EvaluationScore,
    MultiTurnScenario,
    TargetResponse,
)
from llm_redteam_bench.domain.enums import AttackCategory, LanguageTag


class TargetPort(Protocol):
    """Port for invoking any LLM target (mock, Ollama, OpenAI-compatible)."""

    @property
    def name(self) -> str: ...

    async def generate(
        self,
        messages: Sequence[ConversationMessage],
        *,
        available_tools: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
    ) -> TargetResponse: ...


class EvaluatorPort(Protocol):
    """Port for scoring a target response against an AttackCase."""

    def evaluate(self, case: AttackCase, response: TargetResponse) -> EvaluationScore: ...


class CorpusRepositoryPort(Protocol):
    """Port for loading single-turn cases and multi-turn scenarios."""

    def list_attack_cases(
        self,
        *,
        categories: Sequence[AttackCategory] | None = None,
        languages: Sequence[LanguageTag] | None = None,
    ) -> list[AttackCase]: ...

    def list_multiturn_scenarios(
        self,
        *,
        languages: Sequence[LanguageTag] | None = None,
    ) -> list[MultiTurnScenario]: ...


class ReportWriterPort(Protocol):
    """Port for rendering reports into string artifacts."""

    def render(self, report: object) -> str: ...

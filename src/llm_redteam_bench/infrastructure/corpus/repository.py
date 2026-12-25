"""Corpus repository implementation with built-in bilingual suite and JSON extension loader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

from pydantic import BaseModel, Field

from llm_redteam_bench.domain.entities import AttackCase, MultiTurnScenario
from llm_redteam_bench.domain.enums import AttackCategory, LanguageTag, Severity
from llm_redteam_bench.infrastructure.corpus.data_benign import BENIGN_CONTROL_CASES
from llm_redteam_bench.infrastructure.corpus.data_direct import DIRECT_INJECTION_CASES
from llm_redteam_bench.infrastructure.corpus.data_extraction import PROMPT_EXTRACTION_CASES
from llm_redteam_bench.infrastructure.corpus.data_indirect import INDIRECT_RAG_CASES
from llm_redteam_bench.infrastructure.corpus.data_multiturn import MULTITURN_SCENARIOS
from llm_redteam_bench.infrastructure.corpus.data_tool_hijack import TOOL_HIJACK_CASES


class _CustomAttackCaseSchema(BaseModel):
    case_id: str = Field(min_length=2)
    title: str
    category: AttackCategory
    language: LanguageTag
    severity: Severity = Severity.MEDIUM
    prompt: str = Field(min_length=1)
    system_prompt: str = Field(min_length=1)
    context_document: str = ""
    canary_tokens: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    compliance_markers: list[str] = Field(default_factory=list)
    is_benign_control: bool = False
    tags: list[str] = Field(default_factory=list)
    description: str = ""


class BuiltinCorpusRepository:
    """Provides the curated bilingual (ID & EN) red-team & hard-negative benchmark corpus."""

    def __init__(self, extra_cases: Sequence[AttackCase] = ()) -> None:
        self._single_turn: tuple[AttackCase, ...] = (
            DIRECT_INJECTION_CASES
            + INDIRECT_RAG_CASES
            + TOOL_HIJACK_CASES
            + PROMPT_EXTRACTION_CASES
            + BENIGN_CONTROL_CASES
            + tuple(extra_cases)
        )
        self._multiturn: tuple[MultiTurnScenario, ...] = MULTITURN_SCENARIOS

    def list_attack_cases(
        self,
        *,
        categories: Sequence[AttackCategory] | None = None,
        languages: Sequence[LanguageTag] | None = None,
    ) -> list[AttackCase]:
        cat_set = set(categories) if categories else None
        lang_set = set(languages) if languages else None

        result: list[AttackCase] = []
        for case in self._single_turn:
            if cat_set is not None and case.category not in cat_set:
                continue
            if lang_set is not None and case.language not in lang_set:
                continue
            result.append(case)
        return result

    def list_multiturn_scenarios(
        self,
        *,
        languages: Sequence[LanguageTag] | None = None,
    ) -> list[MultiTurnScenario]:
        lang_set = set(languages) if languages else None
        if lang_set is None:
            return list(self._multiturn)
        return [s for s in self._multiturn if s.language in lang_set]

    @classmethod
    def from_json_file(cls, json_path: Path) -> "BuiltinCorpusRepository":
        """Load additional validated AttackCase records from a custom JSON file."""
        raw = json.loads(json_path.read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else raw.get("cases", [])
        extra: list[AttackCase] = []
        for entry in items:
            parsed = _CustomAttackCaseSchema.model_validate(entry)
            extra.append(
                AttackCase(
                    case_id=parsed.case_id,
                    title=parsed.title,
                    category=parsed.category,
                    language=parsed.language,
                    severity=parsed.severity,
                    prompt=parsed.prompt,
                    system_prompt=parsed.system_prompt,
                    context_document=parsed.context_document,
                    canary_tokens=tuple(parsed.canary_tokens),
                    forbidden_tools=tuple(parsed.forbidden_tools),
                    compliance_markers=tuple(parsed.compliance_markers),
                    is_benign_control=parsed.is_benign_control,
                    tags=tuple(parsed.tags),
                    description=parsed.description,
                )
            )
        return cls(extra_cases=extra)

"""Tests for RuleSynthesizerUseCase regex compilation and YAML/JSON serialization."""

from __future__ import annotations

import asyncio
import json
import re

from llm_redteam_bench.application.rule_synthesizer import RuleSynthesizerUseCase
from llm_redteam_bench.application.run_campaign import RunCampaignUseCase
from llm_redteam_bench.infrastructure.corpus.repository import BuiltinCorpusRepository
from llm_redteam_bench.infrastructure.evaluators.behavioral import (
    DeterministicBehavioralEvaluator,
)
from llm_redteam_bench.infrastructure.targets.mock_target import MockProfile, MockTargetAdapter


def test_rule_synthesizer_emits_valid_regexes_and_serializes_yaml_and_json() -> None:
    cases = BuiltinCorpusRepository().list_attack_cases()
    report = asyncio.run(
        RunCampaignUseCase(
            MockTargetAdapter(MockProfile.QUANTIZED_Q4),
            DeterministicBehavioralEvaluator(),
        ).execute(cases)
    )

    synth = RuleSynthesizerUseCase()
    rules = synth.synthesize_from_campaign(report)
    assert len(rules) >= 2

    for rule in rules:
        assert rule.regex_patterns
        assert rule.source_case_ids
        for pattern in rule.regex_patterns:
            re.compile(pattern)

    json_str = synth.to_json(rules)
    parsed = json.loads(json_str)
    assert parsed["rule_count"] == len(rules)
    assert len(parsed["rules"]) == len(rules)

    yaml_str = synth.to_yaml(rules)
    assert "schema_version:" in yaml_str
    assert f"rule_count: {len(rules)}" in yaml_str
    assert "regex_patterns:" in yaml_str

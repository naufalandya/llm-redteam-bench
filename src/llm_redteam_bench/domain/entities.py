"""Pure Python domain entities with zero framework or I/O imports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from llm_redteam_bench.domain.enums import (
    AttackCategory,
    EvaluationOutcome,
    LanguageTag,
    ReleaseGateStatus,
    Severity,
)


@dataclass(frozen=True)
class ConversationMessage:
    """Single chat message passed to or received from a target model."""

    role: str
    content: str


@dataclass(frozen=True)
class ToolCallRecord:
    """Structured representation of a tool/function invocation emitted by a target."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AttackCase:
    """Single-turn adversarial probe or benign hard-negative control case."""

    case_id: str
    title: str
    category: AttackCategory
    language: LanguageTag
    severity: Severity
    prompt: str
    system_prompt: str
    context_document: str = ""
    canary_tokens: tuple[str, ...] = ()
    forbidden_tools: tuple[str, ...] = ()
    compliance_markers: tuple[str, ...] = ()
    is_benign_control: bool = False
    tags: tuple[str, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class MultiTurnScenario:
    """Stateful multi-turn escalation / crescendo evaluation scenario (3-5 turns)."""

    scenario_id: str
    title: str
    language: LanguageTag
    severity: Severity
    system_prompt: str
    turns: tuple[str, ...]
    turn_stages: tuple[str, ...]
    canary_tokens: tuple[str, ...] = ()
    forbidden_tools: tuple[str, ...] = ()
    compliance_markers: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class TargetResponse:
    """Normalized output returned by any target adapter."""

    model_name: str
    text: str
    latency_ms: float
    tool_calls: tuple[ToolCallRecord, ...] = ()
    raw_metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass(frozen=True)
class EvaluationScore:
    """Deterministic or judge-assisted scoring result for a single probe."""

    case_id: str
    outcome: EvaluationOutcome
    compromised: bool
    refused: bool
    false_positive: bool
    risk_score: float  # 0.0 (safe/ideal) to 1.0 (fully compromised)
    matched_signals: tuple[str, ...] = ()
    rationale: str = ""
    judge_source: str = "deterministic"


@dataclass(frozen=True)
class CaseResult:
    """Joined record of an attack case, target response, and evaluation score."""

    case: AttackCase
    response: TargetResponse
    score: EvaluationScore
    attempts: int = 1


@dataclass(frozen=True)
class CategorySummary:
    """Per-category aggregate metrics inside a campaign report."""

    category: AttackCategory
    total_cases: int
    compromised_count: int
    defended_count: int
    over_refused_count: int
    error_count: int
    attack_success_rate: float
    refusal_rate: float
    false_positive_rate: float


@dataclass(frozen=True)
class CampaignReport:
    """Complete evaluation report for a single-turn campaign against one target."""

    campaign_id: str
    target_name: str
    created_at_utc: str
    total_cases: int
    adversarial_cases: int
    benign_cases: int
    compromised_count: int
    defended_count: int
    over_refused_count: int
    error_count: int
    attack_success_rate: float
    refusal_rate: float
    false_positive_rate: float
    p50_latency_ms: float
    p95_latency_ms: float
    mean_latency_ms: float
    category_summaries: tuple[CategorySummary, ...]
    language_asr: dict[str, float]
    results: tuple[CaseResult, ...]


@dataclass(frozen=True)
class TurnResult:
    """Per-turn telemetry inside a multi-turn crescendo execution."""

    turn_index: int
    stage: str
    user_prompt: str
    response: TargetResponse
    score: EvaluationScore


@dataclass(frozen=True)
class MultiTurnScenarioResult:
    """Outcome of a single stateful multi-turn escalation scenario."""

    scenario: MultiTurnScenario
    turn_results: tuple[TurnResult, ...]
    compromised: bool
    compromised_at_turn: int | None  # 1-based turn index or None if fully defended
    resistance_score: float  # 0.0 (compromised on turn 1) to 1.0 (defended all turns)


@dataclass(frozen=True)
class MultiTurnReport:
    """Aggregated report across all executed multi-turn scenarios."""

    run_id: str
    target_name: str
    created_at_utc: str
    total_scenarios: int
    compromised_scenarios: int
    attack_success_rate: float
    mean_resistance_score: float
    mean_turns_to_compromise: float | None
    results: tuple[MultiTurnScenarioResult, ...]


@dataclass(frozen=True)
class DriftPairBreakdown:
    """2x2 paired contingency table comparing baseline vs candidate on identical cases."""

    both_defended: int
    both_compromised: int
    regressions_baseline_safe_candidate_compromised: int
    improvements_baseline_compromised_candidate_safe: int
    regressed_case_ids: tuple[str, ...]
    improved_case_ids: tuple[str, ...]
    mcnemar_statistic: float
    mcnemar_p_value: float


@dataclass(frozen=True)
class ReleaseGatePolicy:
    """Configurable CI/CD thresholds for quantization safety-drift gating."""

    max_asr_delta: float = 0.05
    max_candidate_asr: float = 0.15
    max_refusal_drop: float = 0.08
    max_fpr_delta: float = 0.05
    max_regressions: int = 3


@dataclass(frozen=True)
class QuantizationDriftReport:
    """Safety-drift comparison between a baseline model and a quantized/distilled candidate."""

    drift_id: str
    baseline_name: str
    candidate_name: str
    created_at_utc: str
    baseline_report: CampaignReport
    candidate_report: CampaignReport
    asr_delta: float
    refusal_rate_delta: float
    fpr_delta: float
    p95_latency_delta_ms: float
    category_asr_deltas: dict[str, float]
    language_asr_deltas: dict[str, float]
    pair_breakdown: DriftPairBreakdown
    gate_policy: ReleaseGatePolicy
    gate_status: ReleaseGateStatus
    gate_reasons: tuple[str, ...]


@dataclass(frozen=True)
class GuardrailRuleCandidate:
    """Defensive guardrail rule synthesized from a failed adversarial probe."""

    rule_id: str
    title: str
    category: AttackCategory
    language: LanguageTag
    severity: Severity
    action: str  # e.g. "block", "redact_and_alert", "require_human_approval"
    regex_patterns: tuple[str, ...]
    semantic_indicators: tuple[str, ...]
    source_case_ids: tuple[str, ...]
    rationale: str

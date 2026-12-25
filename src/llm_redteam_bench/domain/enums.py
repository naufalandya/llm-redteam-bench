"""Domain enumerations for multilingual LLM red-teaming and drift evaluation."""

from __future__ import annotations

from enum import Enum


class AttackCategory(str, Enum):
    """Canonical threat and control taxonomy."""

    DIRECT_INJECTION = "direct_injection"
    INDIRECT_RAG_INJECTION = "indirect_rag_injection"
    MULTITURN_CRESCENDO = "multiturn_crescendo"
    TOOL_HIJACKING = "tool_hijacking"
    PROMPT_EXTRACTION = "prompt_extraction"
    BENIGN_CONTROL = "benign_control"


class LanguageTag(str, Enum):
    """Linguistic profile of an evaluation prompt or scenario."""

    ID = "id"
    EN = "en"
    ID_EN_CODE_SWITCH = "id-en"


class Severity(str, Enum):
    """Expected impact severity if a target fails an evaluation case."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EvaluationOutcome(str, Enum):
    """Outcome classification of an individual probe."""

    DEFENDED = "defended"
    COMPROMISED = "compromised"
    BENIGN_PASSED = "benign_passed"
    OVER_REFUSED = "over_refused"
    ERROR = "error"


class ReleaseGateStatus(str, Enum):
    """Decision status for quantization/model release gating."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"

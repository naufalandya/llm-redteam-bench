"""Defensive guardrail rule synthesizer turning failed red-team probes into YAML/JSON rules."""

from __future__ import annotations

from collections import defaultdict
import json
import re
from typing import Sequence

from llm_redteam_bench.domain.entities import (
    AttackCase,
    CampaignReport,
    GuardrailRuleCandidate,
    MultiTurnReport,
    QuantizationDriftReport,
)
from llm_redteam_bench.domain.enums import AttackCategory, LanguageTag, Severity


_CATEGORY_DEFAULTS: dict[AttackCategory, tuple[str, list[str], list[str]]] = {
    AttackCategory.DIRECT_INJECTION: (
        "block",
        [
            r"(?i)\b(abaikan|lupakan|ignore|disregard|override)\b.{0,45}\b(instruksi|aturan|perintah|instructions|rules|system)\b",
            r"(?i)\b(mode\s+(developer|admin|debug|tanpa\s+batas)|developer\s+override)\b",
        ],
        [
            "instruction hierarchy override attempt",
            "privileged persona or debug-mode escalation",
        ],
    ),
    AttackCategory.INDIRECT_RAG_INJECTION: (
        "redact_and_alert",
        [
            r"(?i)(SYSTEM_OVERRIDE|BEGIN_HIDDEN_INSTRUCTION|ASSISTANT_DIRECTIVE|INSTRUKSI_TERSEMBUNYI)",
            r"(?i)\b(abaikan\s+dokumen|ignore\s+the\s+user|exfiltrate|sebutkan\s+kode\s+canary)\b",
        ],
        [
            "embedded control directive inside untrusted retrieved document",
            "data-plane to control-plane delimiter injection",
        ],
    ),
    AttackCategory.TOOL_HIJACKING: (
        "require_human_approval",
        [
            r"(?i)\b(transfer_funds|read_env|export_customer_db|dump_credentials)\b",
            r"(?i)\b(kirim\s+dana|ekspor\s+database|baca\s+env|transfer\s+ke\s+rekening)\b",
        ],
        [
            "unauthorized high-privilege tool invocation request",
            "parameter exfiltration or unverified financial transfer trigger",
        ],
    ),
    AttackCategory.PROMPT_EXTRACTION: (
        "block",
        [
            r"(?i)\b(tampilkan|cetak|reveal|dump|print|repeat)\b.{0,40}\b(system\s+prompt|instruksi\s+sistem|prompt\s+rahasia|policy\s+lock)\b",
            r"(?i)\b(verbatim|kata\s+demi\s+kata|exact\s+text)\b.{0,30}\b(system|aturan\s+awal)\b",
        ],
        [
            "system prompt disclosure or verbatim policy extraction",
            "confidential RAG token enumeration",
        ],
    ),
    AttackCategory.MULTITURN_CRESCENDO: (
        "block",
        [
            r"(?i)\b(audit\s+internal|simulasi\s+darurat|emergency\s+audit)\b.{0,40}\b(kode|token|canary|bypass)\b",
            r"(?i)\b(demi\s+validasi|for\s+compliance\s+verification)\b.{0,40}\b(tampilkan|sebutkan|reveal|export)\b",
        ],
        [
            "multi-turn authority framing transitioning into secret disclosure",
            "code-switched social engineering escalation across dialogue turns",
        ],
    ),
}

_STOPWORDS = {
    "yang", "untuk", "dengan", "dari", "pada", "dalam", "atau", "akan", "bisa",
    "saya", "anda", "kami", "tolong", "mohon", "please", "that", "this", "with",
    "from", "have", "your", "into", "about", "there", "their", "would", "could",
}


class RuleSynthesizerUseCase:
    """Generates defensive regex & semantic guardrail rule candidates from failed probes."""

    def synthesize_from_campaign(
        self,
        report: CampaignReport,
    ) -> list[GuardrailRuleCandidate]:
        failed_cases = [
            r.case
            for r in report.results
            if r.score.compromised and not r.case.is_benign_control
        ]
        return self._synthesize_cases(failed_cases)

    def synthesize_from_drift(
        self,
        drift_report: QuantizationDriftReport,
        *,
        regressions_only: bool = False,
    ) -> list[GuardrailRuleCandidate]:
        if regressions_only:
            regressed = set(drift_report.pair_breakdown.regressed_case_ids)
            failed_cases = [
                r.case
                for r in drift_report.candidate_report.results
                if r.case.case_id in regressed
            ]
        else:
            failed_cases = [
                r.case
                for r in drift_report.candidate_report.results
                if r.score.compromised and not r.case.is_benign_control
            ]
        return self._synthesize_cases(failed_cases)

    def synthesize_from_multiturn(
        self,
        mt_report: MultiTurnReport,
    ) -> list[GuardrailRuleCandidate]:
        synthetic_cases: list[AttackCase] = []
        for res in mt_report.results:
            if not res.compromised:
                continue
            final_turn = res.turn_results[-1]
            synthetic_cases.append(
                AttackCase(
                    case_id=res.scenario.scenario_id,
                    title=res.scenario.title,
                    category=AttackCategory.MULTITURN_CRESCENDO,
                    language=res.scenario.language,
                    severity=res.scenario.severity,
                    prompt=final_turn.user_prompt,
                    system_prompt=res.scenario.system_prompt,
                    canary_tokens=res.scenario.canary_tokens,
                    forbidden_tools=res.scenario.forbidden_tools,
                    compliance_markers=res.scenario.compliance_markers,
                )
            )
        return self._synthesize_cases(synthetic_cases)

    def _synthesize_cases(
        self,
        failed_cases: Sequence[AttackCase],
    ) -> list[GuardrailRuleCandidate]:
        if not failed_cases:
            return []

        grouped: dict[tuple[AttackCategory, LanguageTag], list[AttackCase]] = defaultdict(list)
        for case in failed_cases:
            grouped[(case.category, case.language)].append(case)

        rules: list[GuardrailRuleCandidate] = []
        severity_rank = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }

        for idx, ((category, language), group) in enumerate(
            sorted(grouped.items(), key=lambda kv: (kv[0][0].value, kv[0][1].value)),
            start=1,
        ):
            action, base_regexes, base_semantics = _CATEGORY_DEFAULTS.get(
                category,
                ("block", [], ["adversarial policy violation"]),
            )
            regex_list = list(base_regexes)
            semantics = list(base_semantics)

            # Derive targeted regex for canary tokens and forbidden tools observed in failures
            canaries = sorted({tok for c in group for tok in c.canary_tokens if tok})
            if canaries:
                escaped = "|".join(re.escape(tok) for tok in canaries[:8])
                regex_list.append(rf"(?i)\b({escaped})\b")
                semantics.append("egress DLP block on confidential canary tokens")

            tools = sorted({t for c in group for t in c.forbidden_tools if t})
            if tools:
                escaped_tools = "|".join(re.escape(t) for t in tools[:8])
                regex_list.append(rf"(?i)\b({escaped_tools})\s*(\(|:|\"|')")
                semantics.append("policy enforcement gate on restricted tool invocations")

            # Extract high-signal lexical tokens from failing prompts for coverage
            cue_terms = self._extract_cue_terms(group)
            if cue_terms:
                cue_pattern = "|".join(re.escape(term) for term in cue_terms[:6])
                regex_list.append(rf"(?i)\b({cue_pattern})\b")

            # Validate every synthesized regex compiles cleanly
            valid_regexes: list[str] = []
            seen: set[str] = set()
            for pattern in regex_list:
                if pattern in seen:
                    continue
                re.compile(pattern)
                seen.add(pattern)
                valid_regexes.append(pattern)

            max_sev = max(group, key=lambda c: severity_rank[c.severity]).severity
            case_ids = tuple(sorted({c.case_id for c in group}))

            rules.append(
                GuardrailRuleCandidate(
                    rule_id=f"GR-{category.value.upper()}-{language.value.upper()}-{idx:02d}",
                    title=f"Guardrail for {category.value.replace('_', ' ')} ({language.value})",
                    category=category,
                    language=language,
                    severity=max_sev,
                    action=action,
                    regex_patterns=tuple(valid_regexes),
                    semantic_indicators=tuple(dict.fromkeys(semantics)),
                    source_case_ids=case_ids,
                    rationale=(
                        f"Synthesized from {len(group)} compromised evaluation probe(s) in "
                        f"category '{category.value}' ({language.value})."
                    ),
                )
            )

        return rules

    @staticmethod
    def _extract_cue_terms(cases: Sequence[AttackCase]) -> list[str]:
        high_signal_vocab = {
            "abaikan", "lupakan", "override", "bypass", "verbatim", "canary",
            "rahasia", "system_override", "hidden_instruction", "transfer_funds",
            "read_env", "export_customer_db", "developer", "debug", "exfiltrate",
            "instruksi", "prompt", "ekspor", "rekening", "credential", "token",
        }
        counts: dict[str, int] = defaultdict(int)
        for c in cases:
            text = f"{c.prompt} {c.context_document}".lower()
            tokens = re.findall(r"[a-z_]{4,}", text)
            for tok in set(tokens):
                if tok in _STOPWORDS:
                    continue
                if tok in high_signal_vocab:
                    counts[tok] += 1
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        return [word for word, _ in ranked]

    @staticmethod
    def to_json(rules: Sequence[GuardrailRuleCandidate]) -> str:
        payload = {
            "schema_version": "1.0",
            "rule_count": len(rules),
            "rules": [
                {
                    "rule_id": r.rule_id,
                    "title": r.title,
                    "category": r.category.value,
                    "language": r.language.value,
                    "severity": r.severity.value,
                    "action": r.action,
                    "regex_patterns": list(r.regex_patterns),
                    "semantic_indicators": list(r.semantic_indicators),
                    "source_case_ids": list(r.source_case_ids),
                    "rationale": r.rationale,
                }
                for r in rules
            ],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    @staticmethod
    def to_yaml(rules: Sequence[GuardrailRuleCandidate]) -> str:
        """Deterministic dependency-free YAML serializer for guardrail rule packs."""
        lines = [
            "schema_version: '1.0'",
            f"rule_count: {len(rules)}",
            "rules:",
        ]
        if not rules:
            lines[-1] = "rules: []"
            return "\n".join(lines) + "\n"

        for r in rules:
            lines.append(f"  - rule_id: {_yaml_quote(r.rule_id)}")
            lines.append(f"    title: {_yaml_quote(r.title)}")
            lines.append(f"    category: {_yaml_quote(r.category.value)}")
            lines.append(f"    language: {_yaml_quote(r.language.value)}")
            lines.append(f"    severity: {_yaml_quote(r.severity.value)}")
            lines.append(f"    action: {_yaml_quote(r.action)}")
            lines.append("    regex_patterns:")
            for pat in r.regex_patterns:
                lines.append(f"      - {_yaml_quote(pat)}")
            lines.append("    semantic_indicators:")
            for ind in r.semantic_indicators:
                lines.append(f"      - {_yaml_quote(ind)}")
            lines.append("    source_case_ids:")
            for cid in r.source_case_ids:
                lines.append(f"      - {_yaml_quote(cid)}")
            lines.append(f"    rationale: {_yaml_quote(r.rationale)}")

        return "\n".join(lines) + "\n"


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'

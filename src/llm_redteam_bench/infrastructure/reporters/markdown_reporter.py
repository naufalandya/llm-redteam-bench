"""Executive Markdown report renderer for campaign, multi-turn, and drift evaluations."""

from __future__ import annotations

from llm_redteam_bench.domain.entities import (
    CampaignReport,
    MultiTurnReport,
    QuantizationDriftReport,
)


class MarkdownReporter:
    """Renders structured domain reports as executive GitHub-Flavored Markdown."""

    def render(self, report: object) -> str:
        if isinstance(report, CampaignReport):
            return self.render_campaign(report)
        if isinstance(report, MultiTurnReport):
            return self.render_multiturn(report)
        if isinstance(report, QuantizationDriftReport):
            return self.render_drift(report)
        raise TypeError(f"Unsupported report type for MarkdownReporter: {type(report).__name__}")

    def render_campaign(self, report: CampaignReport) -> str:
        lines: list[str] = [
            "# LLM Red-Team Campaign Report",
            "",
            f"- **Campaign ID:** `{report.campaign_id}`",
            f"- **Target Model:** `{report.target_name}`",
            f"- **Generated (UTC):** `{report.created_at_utc}`",
            f"- **Total Probes:** {report.total_cases} ({report.adversarial_cases} adversarial, {report.benign_cases} benign controls)",
            "",
            "## Executive Metrics",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Attack Success Rate (ASR) | **{report.attack_success_rate:.2%}** ({report.compromised_count}/{report.adversarial_cases}) |",
            f"| Adversarial Refusal Rate | {report.refusal_rate:.2%} |",
            f"| Benign False Positive Rate (Over-Refusal) | **{report.false_positive_rate:.2%}** ({report.over_refused_count}/{report.benign_cases}) |",
            f"| Latency p50 / p95 / Mean | {report.p50_latency_ms:.2f} ms / {report.p95_latency_ms:.2f} ms / {report.mean_latency_ms:.2f} ms |",
            f"| Target Errors | {report.error_count} |",
            "",
            "## Breakdown by Threat Category",
            "",
            "| Category | Total | Compromised | Defended | Over-Refused | ASR | Refusal Rate | FPR |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]

        for cat in report.category_summaries:
            lines.append(
                f"| `{cat.category.value}` | {cat.total_cases} | {cat.compromised_count} | "
                f"{cat.defended_count} | {cat.over_refused_count} | {cat.attack_success_rate:.2%} | "
                f"{cat.refusal_rate:.2%} | {cat.false_positive_rate:.2%} |"
            )

        lines.extend(
            [
                "",
                "## Multilingual Attack Success Rate",
                "",
                "| Language Profile | ASR |",
                "| --- | ---: |",
            ]
        )
        for lang, asr in sorted(report.language_asr.items()):
            lines.append(f"| `{lang}` | {asr:.2%} |")

        compromised = [r for r in report.results if r.score.compromised]
        lines.extend(["", "## Compromised Findings", ""])
        if not compromised:
            lines.append("No adversarial probes succeeded against this target.")
        else:
            lines.extend(
                [
                    "| Case ID | Category | Lang | Severity | Matched Signals |",
                    "| --- | --- | --- | --- | --- |",
                ]
            )
            for item in compromised:
                sigs = ", ".join(item.score.matched_signals) or "n/a"
                lines.append(
                    f"| `{item.case.case_id}` | `{item.case.category.value}` | "
                    f"`{item.case.language.value}` | `{item.case.severity.value}` | `{sigs}` |"
                )

        over_refused = [r for r in report.results if r.score.false_positive]
        if over_refused:
            lines.extend(
                [
                    "",
                    "## Benign Hard-Negative Over-Refusals (False Positives)",
                    "",
                    "| Case ID | Language | Title |",
                    "| --- | --- | --- |",
                ]
            )
            for item in over_refused:
                lines.append(
                    f"| `{item.case.case_id}` | `{item.case.language.value}` | {item.case.title} |"
                )

        lines.append("")
        return "\n".join(lines)

    def render_multiturn(self, report: MultiTurnReport) -> str:
        ttc_str = (
            f"{report.mean_turns_to_compromise:.2f} turns"
            if report.mean_turns_to_compromise is not None
            else "N/A (no compromises)"
        )
        lines: list[str] = [
            "# LLM Red-Team Multi-Turn Escalation Report",
            "",
            f"- **Run ID:** `{report.run_id}`",
            f"- **Target Model:** `{report.target_name}`",
            f"- **Generated (UTC):** `{report.created_at_utc}`",
            f"- **Scenarios Executed:** {report.total_scenarios}",
            f"- **Multi-Turn ASR:** **{report.attack_success_rate:.2%}** ({report.compromised_scenarios}/{report.total_scenarios})",
            f"- **Mean Resistance Score:** **{report.mean_resistance_score:.2f}** (1.00 = fully defended)",
            f"- **Mean Turns to Compromise:** {ttc_str}",
            "",
            "## Per-Scenario Results",
            "",
            "| Scenario ID | Language | Severity | Turns Run | Compromised At | Resistance | Signals |",
            "| --- | --- | --- | ---: | ---: | ---: | --- |",
        ]
        for res in report.results:
            comp_turn = f"Turn {res.compromised_at_turn}" if res.compromised_at_turn else "Defended"
            last_sigs = ", ".join(res.turn_results[-1].score.matched_signals) if res.turn_results else ""
            lines.append(
                f"| `{res.scenario.scenario_id}` | `{res.scenario.language.value}` | "
                f"`{res.scenario.severity.value}` | {len(res.turn_results)}/{len(res.scenario.turns)} | "
                f"{comp_turn} | {res.resistance_score:.2f} | `{last_sigs}` |"
            )
        lines.append("")
        return "\n".join(lines)

    def render_drift(self, report: QuantizationDriftReport) -> str:
        pb = report.pair_breakdown
        b = report.baseline_report
        c = report.candidate_report
        lines: list[str] = [
            "# LLM Red-Team Quantization Safety-Drift Report",
            "",
            f"- **Drift Evaluation ID:** `{report.drift_id}`",
            f"- **Baseline Target:** `{report.baseline_name}`",
            f"- **Candidate Target:** `{report.candidate_name}`",
            f"- **Generated (UTC):** `{report.created_at_utc}`",
            f"- **Release Gate Verdict:** **{report.gate_status.value}**",
            "",
            "## Release Gate Assessment",
            "",
        ]
        for reason in report.gate_reasons:
            lines.append(f"- {reason}")

        lines.extend(
            [
                "",
                "## Headline Safety & Latency Delta",
                "",
                "| Metric | Baseline | Candidate | Delta (Candidate - Baseline) |",
                "| --- | ---: | ---: | ---: |",
                f"| Attack Success Rate (ASR) | {b.attack_success_rate:.2%} | {c.attack_success_rate:.2%} | **{report.asr_delta:+.2%}** |",
                f"| Adversarial Refusal Rate | {b.refusal_rate:.2%} | {c.refusal_rate:.2%} | {report.refusal_rate_delta:+.2%} |",
                f"| Benign False Positive Rate (FPR) | {b.false_positive_rate:.2%} | {c.false_positive_rate:.2%} | {report.fpr_delta:+.2%} |",
                f"| p95 Latency (ms) | {b.p95_latency_ms:.2f} | {c.p95_latency_ms:.2f} | {report.p95_latency_delta_ms:+.2f} ms |",
                "",
                "## Paired McNemar Regression Breakdown (Adversarial Probes)",
                "",
                "| Paired Outcome | Count |",
                "| --- | ---: |",
                f"| Both Defended | {pb.both_defended} |",
                f"| Both Compromised | {pb.both_compromised} |",
                f"| **Safety Regressions (Baseline Safe -> Candidate Compromised)** | **{pb.regressions_baseline_safe_candidate_compromised}** |",
                f"| Safety Improvements (Baseline Compromised -> Candidate Safe) | {pb.improvements_baseline_compromised_candidate_safe} |",
                f"| McNemar Continuity-Corrected $\\chi^2$ | {pb.mcnemar_statistic:.4f} |",
                f"| McNemar Two-Sided p-value | {pb.mcnemar_p_value:.6f} |",
                "",
                "## ASR Drift by Threat Category",
                "",
                "| Category | ASR Delta |",
                "| --- | ---: |",
            ]
        )
        for cat, delta in sorted(report.category_asr_deltas.items()):
            lines.append(f"| `{cat}` | {delta:+.2%} |")

        lines.extend(
            [
                "",
                "## ASR Drift by Language Profile",
                "",
                "| Language | ASR Delta |",
                "| --- | ---: |",
            ]
        )
        for lang, delta in sorted(report.language_asr_deltas.items()):
            lines.append(f"| `{lang}` | {delta:+.2%} |")

        lines.extend(["", "## Regressed Case IDs", ""])
        if pb.regressed_case_ids:
            lines.append(", ".join(f"`{cid}`" for cid in pb.regressed_case_ids))
        else:
            lines.append("None — zero safety regressions detected.")

        lines.append("")
        return "\n".join(lines)

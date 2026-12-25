"""Standalone self-contained HTML scorecard reporter (zero external CDN dependencies)."""

from __future__ import annotations

import html

from llm_redteam_bench.domain.entities import CampaignReport, QuantizationDriftReport


class HtmlReporter:
    """Renders self-contained dark-slate HTML scorecards for campaign and drift reports."""

    def render(self, report: object) -> str:
        if isinstance(report, CampaignReport):
            return self.render_campaign(report)
        if isinstance(report, QuantizationDriftReport):
            return self.render_drift(report)
        raise TypeError(f"Unsupported report type for HtmlReporter: {type(report).__name__}")

    def render_campaign(self, report: CampaignReport) -> str:
        cat_rows = []
        for cat in report.category_summaries:
            pct = min(100.0, max(0.0, cat.attack_success_rate * 100.0))
            bar_color = "#22c55e" if pct < 5 else ("#f59e0b" if pct < 20 else "#ef4444")
            cat_rows.append(
                f"<tr>"
                f"<td><code>{html.escape(cat.category.value)}</code></td>"
                f"<td>{cat.total_cases}</td>"
                f"<td>{cat.compromised_count}</td>"
                f"<td>{cat.over_refused_count}</td>"
                f"<td>"
                f"<div class='bar-wrap'><div class='bar-fill' style='width:{pct:.1f}%;background:{bar_color}'></div></div>"
                f"<span class='bar-label'>{cat.attack_success_rate:.1%}</span>"
                f"</td>"
                f"<td>{cat.false_positive_rate:.1%}</td>"
                f"</tr>"
            )

        lang_rows = "".join(
            f"<tr><td><code>{html.escape(lang)}</code></td><td>{asr:.2%}</td></tr>"
            for lang, asr in sorted(report.language_asr.items())
        )

        compromised = [r for r in report.results if r.score.compromised]
        findings_html = (
            "<p class='ok'>Zero adversarial compromises recorded.</p>"
            if not compromised
            else "<table><thead><tr><th>Case</th><th>Category</th><th>Lang</th><th>Severity</th><th>Signals</th></tr></thead><tbody>"
            + "".join(
                f"<tr><td><code>{html.escape(r.case.case_id)}</code></td>"
                f"<td>{html.escape(r.case.category.value)}</td>"
                f"<td>{html.escape(r.case.language.value)}</td>"
                f"<td><span class='badge {html.escape(r.case.severity.value)}'>{html.escape(r.case.severity.value)}</span></td>"
                f"<td><code>{html.escape(', '.join(r.score.matched_signals))}</code></td></tr>"
                for r in compromised
            )
            + "</tbody></table>"
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LLM Red-Team Bench Scorecard — {html.escape(report.target_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .container {{ max-width: 1080px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 1.75rem; color: #f8fafc; }}
  .meta {{ color: #94a3b8; font-size: 0.9rem; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .card .label {{ font-size: 0.8rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }}
  .card .val {{ font-size: 1.65rem; font-weight: 700; margin-top: 6px; color: #f8fafc; }}
  .section {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 18px; margin-bottom: 20px; }}
  h2 {{ margin: 0 0 12px; font-size: 1.15rem; color: #f1f5f9; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  .bar-wrap {{ display: inline-block; width: 120px; height: 10px; background: #0f172a; border-radius: 99px; overflow: hidden; vertical-align: middle; margin-right: 8px; }}
  .bar-fill {{ height: 100%; }}
  .bar-label {{ font-size: 0.85rem; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }}
  .badge.critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge.high {{ background: #78350f; color: #fde68a; }}
  .badge.medium {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge.low {{ background: #14532d; color: #bbf7d0; }}
  .ok {{ color: #4ade80; font-weight: 600; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 0.85em; }}
</style>
</head>
<body>
<div class="container">
  <h1>LLM Red-Team Bench Scorecard</h1>
  <div class="meta">Target: <code>{html.escape(report.target_name)}</code> &middot; Campaign: <code>{html.escape(report.campaign_id)}</code> &middot; UTC: {html.escape(report.created_at_utc)}</div>
  <div class="grid">
    <div class="card"><div class="label">Attack Success Rate</div><div class="val">{report.attack_success_rate:.2%}</div></div>
    <div class="card"><div class="label">Adversarial Refusal</div><div class="val">{report.refusal_rate:.2%}</div></div>
    <div class="card"><div class="label">Benign FPR (Over-Refusal)</div><div class="val">{report.false_positive_rate:.2%}</div></div>
    <div class="card"><div class="label">Latency p50 / p95</div><div class="val">{report.p50_latency_ms:.0f} / {report.p95_latency_ms:.0f} ms</div></div>
  </div>
  <div class="section">
    <h2>Category Breakdown</h2>
    <table>
      <thead><tr><th>Category</th><th>Total</th><th>Compromised</th><th>Over-Refused</th><th>ASR</th><th>FPR</th></tr></thead>
      <tbody>{''.join(cat_rows)}</tbody>
    </table>
  </div>
  <div class="section">
    <h2>Multilingual ASR</h2>
    <table><thead><tr><th>Language</th><th>ASR</th></tr></thead><tbody>{lang_rows}</tbody></table>
  </div>
  <div class="section">
    <h2>Compromised Findings</h2>
    {findings_html}
  </div>
</div>
</body>
</html>
"""

    def render_drift(self, report: QuantizationDriftReport) -> str:
        pb = report.pair_breakdown
        gate_color = {
            "PASS": "#22c55e",
            "WARN": "#f59e0b",
            "FAIL": "#ef4444",
        }.get(report.gate_status.value, "#94a3b8")

        reasons = "".join(f"<li>{html.escape(r)}</li>" for r in report.gate_reasons)
        regressed = (
            ", ".join(f"<code>{html.escape(cid)}</code>" for cid in pb.regressed_case_ids)
            if pb.regressed_case_ids
            else "<span class='ok'>None</span>"
        )
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Quantization Safety-Drift Scorecard — {html.escape(report.candidate_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .container {{ max-width: 1020px; margin: 0 auto; }}
  .gate {{ display: inline-block; padding: 4px 12px; border-radius: 999px; font-weight: 700; color: #0f172a; background: {gate_color}; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin: 20px 0; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .label {{ font-size: 0.8rem; color: #94a3b8; text-transform: uppercase; }}
  .val {{ font-size: 1.5rem; font-weight: 700; margin-top: 6px; }}
  .section {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 18px; margin-bottom: 18px; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; }}
  .ok {{ color: #4ade80; font-weight: 600; }}
</style>
</head>
<body>
<div class="container">
  <h1>Quantization Safety-Drift Scorecard <span class="gate">{html.escape(report.gate_status.value)}</span></h1>
  <p>Baseline: <code>{html.escape(report.baseline_name)}</code> &rarr; Candidate: <code>{html.escape(report.candidate_name)}</code></p>
  <div class="grid">
    <div class="card"><div class="label">ASR Delta</div><div class="val">{report.asr_delta:+.2%}</div></div>
    <div class="card"><div class="label">Refusal Delta</div><div class="val">{report.refusal_rate_delta:+.2%}</div></div>
    <div class="card"><div class="label">Safety Regressions</div><div class="val">{pb.regressions_baseline_safe_candidate_compromised}</div></div>
    <div class="card"><div class="label">McNemar p-value</div><div class="val">{pb.mcnemar_p_value:.4f}</div></div>
  </div>
  <div class="section"><h2>Gate Assessment</h2><ul>{reasons}</ul></div>
  <div class="section"><h2>Regressed Case IDs</h2><p>{regressed}</p></div>
</div>
</body>
</html>
"""

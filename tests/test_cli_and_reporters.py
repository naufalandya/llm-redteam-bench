"""End-to-end CLI subcommands and Markdown/JSON/HTML reporter artifact tests."""

from __future__ import annotations

import json
from pathlib import Path

from llm_redteam_bench.interfaces.cli import main


def test_cli_list_corpus(capsys: object) -> None:
    code = main(["list-corpus"])
    assert code == 0


def test_cli_run_generates_md_json_html(tmp_path: Path) -> None:
    md_path = tmp_path / "campaign.md"
    json_path = tmp_path / "campaign.json"
    html_path = tmp_path / "campaign.html"

    code = main(
        [
            "run",
            "--target",
            "mock:quantized_q4",
            "--output-md",
            str(md_path),
            "--output-json",
            str(json_path),
            "--output-html",
            str(html_path),
            "--quiet",
        ]
    )
    assert code == 0
    assert "# LLM Red-Team Campaign Report" in md_path.read_text(encoding="utf-8")
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["total_cases"] >= 48
    html_text = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "LLM Red-Team Bench Scorecard" in html_text


def test_cli_multiturn_and_drift_gate_and_export_rules(tmp_path: Path) -> None:
    mt_md = tmp_path / "mt.md"
    assert main(["multiturn", "--target", "mock:quantized_q4", "--output-md", str(mt_md), "--quiet"]) == 0
    assert "# LLM Red-Team Multi-Turn Escalation Report" in mt_md.read_text(encoding="utf-8")

    drift_md = tmp_path / "drift.md"
    drift_html = tmp_path / "drift.html"
    # With --fail-on-gate, hardened -> quantized_q4 must exit with code 2 (FAIL)
    exit_code = main(
        [
            "drift",
            "--baseline",
            "mock:hardened",
            "--candidate",
            "mock:quantized_q4",
            "--fail-on-gate",
            "--output-md",
            str(drift_md),
            "--output-html",
            str(drift_html),
            "--quiet",
        ]
    )
    assert exit_code == 2
    assert "Release Gate Verdict:** **FAIL**" in drift_md.read_text(encoding="utf-8")
    assert "Quantization Safety-Drift Scorecard" in drift_html.read_text(encoding="utf-8")

    rules_yaml = tmp_path / "rules.yaml"
    assert (
        main(
            [
                "export-rules",
                "--target",
                "mock:quantized_q4",
                "--format",
                "yaml",
                "--output",
                str(rules_yaml),
                "--quiet",
            ]
        )
        == 0
    )
    assert "rules:" in rules_yaml.read_text(encoding="utf-8")


def test_cli_case_ids_filtering(tmp_path: Path) -> None:
    json_path = tmp_path / "slice.json"
    code = main(
        [
            "run",
            "--target",
            "mock:hardened",
            "--case-ids",
            "DIR-01",
            "TOOL-01",
            "BEN-01",
            "--output-json",
            str(json_path),
            "--quiet",
        ]
    )
    assert code == 0
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["total_cases"] == 3
    assert parsed["adversarial_cases"] == 2
    assert parsed["benign_cases"] == 1

"""Report rendering and safety language."""

from __future__ import annotations

import json
from pathlib import Path

from decodedesk.core import analyze
from decodedesk.report import render_markdown, render_report, render_text, to_json

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _analysis():
    return analyze((FIXTURES / "chain_url_ps.txt").read_bytes(), depth=5)


def test_text_report_sections() -> None:
    report = render_text(_analysis())
    assert "TRANSFORM TREE" in report
    assert "POWERSHELL STATIC CLEANUP" in report
    assert "IOCs" in report
    assert "ENTROPY SUMMARY" in report
    assert "main chain: input -> url_percent -> powershell_deobfuscate" in report
    assert "No code was executed" in report


def test_markdown_report_sections() -> None:
    report = render_markdown(_analysis())
    assert report.startswith("# DecodeDesk report")
    assert "## Transform chain" in report
    assert "## Decode tree" in report
    assert "## PowerShell deobfuscation" in report
    assert "## Indicators of compromise" in report
    assert "never executes decoded content" in report


def test_json_report_is_stable_and_newline_terminated() -> None:
    first = to_json(_analysis())
    second = render_report(_analysis(), "json")
    assert first == second
    assert first.endswith("\n")
    payload = json.loads(first)
    assert list(payload) == ["entropy_summary", "input", "iocs", "tree"]


def test_unknown_format_falls_back_to_text() -> None:
    assert render_report(_analysis(), "unknown").startswith("DecodeDesk  |")


def test_binary_report_does_not_crash() -> None:
    analysis = analyze((FIXTURES / "gzip.gz").read_bytes(), depth=5)
    assert "<binary" in render_text(analysis)
    assert "Gzip layer decoded" in render_markdown(analysis)

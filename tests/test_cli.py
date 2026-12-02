"""CLI argument handling and output formats."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from decodedesk.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "decodedesk 1.0.0" in capsys.readouterr().out


def test_literal_decode(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["decode", "SGVsbG8sIHdvcmxkIQ=="]) == 0
    out = capsys.readouterr().out
    assert "Hello, world!" in out
    assert "No code was executed" in out
    assert "main chain: input -> base64" in out


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["decode", "48656c6c6f", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"input", "tree", "iocs", "entropy_summary"}
    assert payload["entropy_summary"]["main_chain"] == ["input", "hex"]
    assert payload["tree"]["children"][0]["output"] == "Hello"


def test_file_and_depth(capsys: pytest.CaptureFixture[str]) -> None:
    path = FIXTURES / "chain_hex_b64.txt"
    assert main(["decode", "--file", str(path), "--depth", "5", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entropy_summary"]["main_chain"] == ["input", "hex", "base64"]


def test_markdown_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["decode", "SGVsbG8=", "--markdown"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# DecodeDesk report")
    assert "## Indicators of compromise" in out
    assert "Nothing is executed" not in out
    assert "never executes decoded content" in out


def test_markdown_out_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "report.md"
    assert main(["decode", "78656c6c6f", "--markdown-out", str(target)]) == 0
    assert "Wrote Markdown report" in capsys.readouterr().out
    content = target.read_text()
    assert content.startswith("# DecodeDesk report")
    assert "xello" in content


def test_stdin_json_subprocess() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "decodedesk", "decode", "--stdin", "--json"],
        input=b"48656c6c6f",
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["tree"]["children"][0]["output"] == "Hello"


def test_console_script_version() -> None:
    executable = Path(sys.executable).with_name("decodedesk")
    result = subprocess.run(
        [str(executable), "--version"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "decodedesk 1.0.0"


@pytest.mark.parametrize(
    "argv",
    [
        ["decode", "x", "--json", "--markdown"],
        ["decode", ""],
        ["decode", "x", "--depth", "11"],
        ["decode", "x", "--max-nodes", "1"],
        ["decode", "--file", "/definitely/missing"],
        ["decode", "x", "extra"],
    ],
)
def test_invalid_arguments_exit_2(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_unwritable_markdown_target_returns_error(tmp_path: Path) -> None:
    target = tmp_path / "missing" / "report.md"
    assert main(["decode", "SGVsbG8=", "--markdown-out", str(target)]) == 2

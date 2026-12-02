"""Exact JSON golden tests for all deterministic fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from decodedesk.core import analyze
from decodedesk.report import to_json

FIXTURES = Path(__file__).resolve().parent / "fixtures"
GOLDEN = Path(__file__).resolve().parent / "golden"


def _fixture_names() -> list[str]:
    return sorted(path.name for path in FIXTURES.iterdir() if path.is_file())


def test_fixture_count_is_stable() -> None:
    assert len(_fixture_names()) == 19


@pytest.mark.parametrize("name", _fixture_names())
def test_golden_output(name: str) -> None:
    golden_path = GOLDEN / f"{name}.json"
    assert golden_path.exists(), (
        f"missing golden file for {name}; run python scripts/regenerate_goldens.py"
    )
    analysis = analyze((FIXTURES / name).read_bytes(), depth=5)
    assert to_json(analysis) == golden_path.read_text(encoding="utf-8")

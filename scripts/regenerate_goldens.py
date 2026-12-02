"""Regenerate exact golden JSON for every fixture using depth 5."""

from __future__ import annotations

from pathlib import Path

from decodedesk.core import analyze
from decodedesk.report import to_json

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
GOLDEN = ROOT / "tests" / "golden"


def main() -> None:
    GOLDEN.mkdir(parents=True, exist_ok=True)
    names = sorted(path.name for path in FIXTURES.iterdir() if path.is_file())
    for name in names:
        analysis = analyze((FIXTURES / name).read_bytes(), depth=5)
        (GOLDEN / f"{name}.json").write_text(to_json(analysis), encoding="utf-8")
    print(f"Wrote {len(names)} golden files to {GOLDEN}")


if __name__ == "__main__":
    main()

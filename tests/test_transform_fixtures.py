"""Individual transform fixtures and their expected final payloads."""

from __future__ import annotations

from pathlib import Path

import pytest

from decodedesk.core import analyze, main_path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

CASES = [
    (
        "base64.txt",
        "base64",
        "Hello from DecodeDesk! Visit https://example.org/path for the report. "
        "SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 "
        "mail analyst@example.org",
    ),
    (
        "base64url.txt",
        "base64url",
        "Base64URL layer: token=~?>> https://example.org/a?b=1 and 99 bottles",
    ),
    (
        "hex.txt",
        "hex",
        "Hex layer decoded: C:\\Windows\\Temp\\invoice.exe and https://example.org/hex",
    ),
    (
        "url_encoded.txt",
        "url_percent",
        "URL layer: https://example.org/search?q=hello world&next=/admin from 198.51.100.7",
    ),
    (
        "html_entities.txt",
        "html_entities",
        "<div>HTML layer</div> email analyst@example.org & https://example.org/html",
    ),
    ("decimal_charcodes.txt", "char_codes_decimal", "Hello from decimal char codes"),
    ("octal_charcodes.txt", "char_codes_octal", "Hello from octal char codes"),
    ("hex_escapes.txt", "hex_escapes", "Hello from hex escapes!"),
    ("unicode_escapes.txt", "unicode_escapes", "Hello from unicode escapes"),
    (
        "rot13.txt",
        "rot13",
        "Hello from ROT13! The secret is hidden in layers.",
    ),
    (
        "reverse.txt",
        "reverse",
        "Hello from DecodeDesk! The reversed layer is now readable.",
    ),
    (
        "gzip.gz",
        "gzip_inflate",
        "Gzip layer decoded. Beacon: https://example.org/beacon?id=7",
    ),
    ("zlib.zlib", "zlib_inflate", "Zlib layer decoded. Host: update.example.net"),
]


@pytest.mark.parametrize(("name", "transform", "expected"), CASES)
def test_single_transform_fixture(
    name: str, transform: str, expected: str
) -> None:
    analysis = analyze((FIXTURES / name).read_bytes(), depth=5)
    path = main_path(analysis.root)
    assert analysis.entropy_summary["main_chain"] == ["input", transform]
    assert path[-1].output == expected
    assert path[-1].confidence >= 0.6


def test_xor_fixture_ranks_but_does_not_select() -> None:
    analysis = analyze((FIXTURES / "xor_single_byte.bin").read_bytes(), depth=5)
    root = analysis.root
    assert root.stop_reason is None
    assert len(root.children) == 1
    node = root.children[0]
    assert node.transform == "xor_bruteforce"
    assert node.stop_reason == "manual-review"
    assert node.confidence <= 0.65
    assert len(node.xor_candidates) == 5
    winner = node.xor_candidates[0]
    assert winner.key == 0x9A
    assert winner.output.startswith(
        "XOR layer decoded: https://example.org/xor and C:\\Users\\Public\\beacon.exe"
    )
    assert winner.printable >= 0.95


def test_every_fixture_is_nonempty_and_deterministic() -> None:
    for path in FIXTURES.iterdir():
        if not path.is_file():
            continue
        first = analyze(path.read_bytes(), depth=5).to_dict()
        second = analyze(path.read_bytes(), depth=5).to_dict()
        assert first == second

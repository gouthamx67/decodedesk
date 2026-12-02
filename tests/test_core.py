"""Recursive analysis limits, confidence, and negative cases."""

from __future__ import annotations

from pathlib import Path

import pytest

from decodedesk.core import (
    DEFAULT_MAX_NODES,
    MAX_INPUT_BYTES,
    analyze,
    analyze_text,
    find_powershell_node,
    main_path,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _nodes(root):
    yield root
    for child in root.children:
        yield from _nodes(child)


def test_plain_english_does_not_decode() -> None:
    analysis = analyze_text(
        "The quick brown fox jumps over the lazy dog and writes a report.",
        depth=5,
    )
    assert analysis.root.children == []
    assert analysis.entropy_summary["nodes"] == 1
    assert analysis.root.stop_reason == "no-further-transforms"


def test_short_base64_is_valid_but_does_not_add_rot13_noise() -> None:
    analysis = analyze_text("dGVzdA==", depth=5)
    transforms = [node.transform for node in _nodes(analysis.root)]
    assert transforms == ["input", "base64"]
    assert main_path(analysis.root)[-1].output == "test"


def test_base64_of_random_bytes_is_ignored() -> None:
    import base64

    encoded = base64.b64encode(bytes(range(60))).decode()
    analysis = analyze_text(encoded, depth=5)
    assert analysis.root.children == []


def test_random_bytes_do_not_get_high_xor_confidence() -> None:
    data = bytes.fromhex(
        "9e3a7c1e55b8d20a4c6e8f1234567890abcdef00112233445566778899aabbcc"
    )
    analysis = analyze(data, depth=5)
    assert len(analysis.root.children) == 1
    node = analysis.root.children[0]
    assert node.transform == "xor_bruteforce"
    assert node.confidence < 0.5
    assert node.stop_reason == "manual-review"


def test_xor_candidates_are_unique_and_key_rounded() -> None:
    analysis = analyze((FIXTURES / "xor_single_byte.bin").read_bytes(), depth=5)
    node = analysis.root.children[0]
    keys = [candidate.key for candidate in node.xor_candidates]
    assert len(keys) == len(set(keys)) == 5
    assert [candidate.key for candidate in node.xor_candidates][0] == 0x9A
    assert node.xor_candidates[0].to_dict()["key"] == "0x9a"


def test_depth_limit_marks_terminal_node() -> None:
    analysis = analyze((FIXTURES / "chain_b64_gzip.txt").read_bytes(), depth=1)
    assert analysis.entropy_summary["nodes"] == 2
    assert analysis.root.children[0].stop_reason == "max-depth"


def test_node_limit_truncates_tree() -> None:
    analysis = analyze((FIXTURES / "chain_b64_gzip.txt").read_bytes(), depth=5, max_nodes=2)
    assert analysis.entropy_summary["nodes"] == 2
    assert analysis.entropy_summary["truncated"] is True
    assert analysis.root.children[0].stop_reason == "node-limit"


def test_can_disable_powershell_pass() -> None:
    analysis = analyze(
        (FIXTURES / "ps_char_join.txt").read_bytes(),
        depth=5,
        include_powershell=False,
    )
    assert find_powershell_node(analysis.root) is None
    assert analysis.entropy_summary["powershell_cleaned"] is False


def test_rejects_invalid_inputs() -> None:
    with pytest.raises(TypeError):
        analyze("not bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        analyze(b"A" * (MAX_INPUT_BYTES + 1))
    with pytest.raises(ValueError):
        analyze(b"test", depth=11)
    with pytest.raises(ValueError):
        analyze(b"test", depth=-1)
    with pytest.raises(ValueError):
        analyze(b"test", max_nodes=1)


def test_defaults_are_documented_and_bounded() -> None:
    assert DEFAULT_MAX_NODES == 300
    assert MAX_INPUT_BYTES == 1_000_000
    analysis = analyze_text("SGVsbG8=")
    assert analysis.depth == 4


def test_entropy_summary_matches_tree() -> None:
    analysis = analyze((FIXTURES / "chain_hex_b64.txt").read_bytes(), depth=5)
    summary = analysis.entropy_summary
    assert summary["nodes"] == len(list(_nodes(analysis.root)))
    assert summary["transform_steps"] == summary["nodes"] - 1
    assert summary["main_chain"] == ["input", "hex", "base64"]
    assert summary["final"] == round(main_path(analysis.root)[-1].entropy, 4)


def test_decompression_output_is_bounded() -> None:
    import gzip

    from decodedesk.decoders import MAX_DECOMPRESSED

    bomb = gzip.compress(b"A" * (MAX_DECOMPRESSED + 10_000), compresslevel=9, mtime=0)
    analysis = analyze(bomb, depth=5)
    transforms = [node.transform for node in _nodes(analysis.root)]
    assert "gzip_inflate" not in transforms
    assert analysis.root.children == []


def test_random_hex_does_not_decode() -> None:
    text = "9e3a7c1e55b8d20a4c6e8f1234567890" * 4
    analysis = analyze_text(text, depth=5)
    assert analysis.root.children == []
    assert analysis.root.stop_reason == "no-further-transforms"

"""Deterministic, side-effect-free string decoders."""

from __future__ import annotations

import base64
import binascii
import html
import re
import zlib
from urllib.parse import unquote_to_bytes

from .entropy import (
    decode_text,
    display_bytes,
    english_likeness,
    is_compressed,
    looks_like_base64,
    plausibility,
    printable_ratio,
    shannon_entropy,
    structure_score,
    xor_likeness,
)
from .models import Candidate, XORCandidate

MAX_DECOMPRESSED = 2_000_000
MAX_XOR_BYTES = 8_192
MIN_XOR_SCORE = 0.50
XOR_KEY_COUNT = 5

TRANSFORM_ORDER = {
    "gzip_inflate": 0,
    "zlib_inflate": 1,
    "base64": 2,
    "base64url": 2,
    "hex": 3,
    "url_percent": 4,
    "html_entities": 5,
    "char_codes_hex": 6,
    "char_codes_octal": 7,
    "char_codes_decimal": 8,
    "hex_escapes": 9,
    "unicode_escapes": 9,
    "rot13": 10,
    "reverse": 11,
    "xor_bruteforce": 12,
}

ROT13_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)

NUMERIC_TOKEN = r"(?:0[xX][0-9A-Fa-f]{1,6}|\d{1,7})"
NUMERIC_SEQUENCE = re.compile(
    rf"\s*{NUMERIC_TOKEN}(?:[\s,;+]+{NUMERIC_TOKEN}){{3,}}\s*"
)


def _confidence(base: float, payload: float, ceiling: float = 0.97) -> float:
    return round(min(ceiling, base + (ceiling - base) * payload), 4)


def _text(data: bytes) -> str | None:
    return decode_text(data)


def decode_base64(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    stripped = text.strip()
    if stripped.lower().startswith("data:") and ";base64," in stripped:
        stripped = stripped.split(",", 1)[1]
    stripped = "".join(stripped.split())
    if len(stripped) < 4:
        return []
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped):
        return []
    url_safe = "-" in stripped or "_" in stripped
    if url_safe and ("+" in stripped or "/" in stripped):
        return []
    body = stripped.rstrip("=")
    if "=" in body:
        return []
    if len(body) % 4 == 1:
        return []
    padded = body + "=" * ((4 - len(body) % 4) % 4)
    try:
        decoded = base64.b64decode(
            padded.replace("-", "+").replace("_", "/"), validate=True
        )
    except (binascii.Error, ValueError):
        return []
    if not decoded or decoded == data:
        return []
    transform = "base64url" if url_safe else "base64"
    label = "Base64URL decode" if url_safe else "Base64 decode"
    alphabet = "URL-safe" if url_safe else "standard"
    if is_compressed(decoded):
        return [
            Candidate(
                transform=transform,
                label=label,
                data=decoded,
                confidence=0.97,
                detail=f"{alphabet} base64, {len(padded)} chars -> {len(decoded)} compressed bytes",
            )
        ]
    decoded_text = _text(decoded)
    if decoded_text is None:
        return []
    payload = plausibility(decoded)
    if payload < 0.34:
        return []
    return [
        Candidate(
            transform=transform,
            label=label,
            data=decoded,
            confidence=_confidence(0.50, payload),
            detail=f"{alphabet} base64, {len(padded)} chars -> {len(decoded)} bytes",
        )
    ]


def decode_hex(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    stripped = "".join(text.split())
    if stripped[:2].lower() == "0x":
        stripped = stripped[2:]
    if (
        len(stripped) < 6
        or len(stripped) % 2 != 0
        or re.fullmatch(r"[0-9A-Fa-f]+", stripped) is None
    ):
        return []
    try:
        decoded = bytes.fromhex(stripped)
    except ValueError:
        return []
    if not decoded or decoded == data:
        return []
    if is_compressed(decoded):
        return [
            Candidate(
                transform="hex",
                label="Hex decode",
                data=decoded,
                confidence=0.96,
                detail=f"{len(stripped)} hex chars -> {len(decoded)} compressed bytes",
            )
        ]
    if _text(decoded) is None:
        return []
    payload = plausibility(decoded)
    if payload < 0.34:
        return []
    return [
        Candidate(
            transform="hex",
            label="Hex decode",
            data=decoded,
            confidence=_confidence(0.52, payload),
            detail=f"{len(stripped)} hex chars -> {len(decoded)} bytes",
        )
    ]


def decode_url(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    matches = re.findall(r"%[0-9A-Fa-f]{2}", text)
    if not matches:
        return []
    try:
        decoded = unquote_to_bytes(text)
    except (UnicodeDecodeError, ValueError):
        return []
    if not decoded or decoded == data:
        return []
    if is_compressed(decoded):
        return [
            Candidate(
                transform="url_percent",
                label="URL / percent decode",
                data=decoded,
                confidence=0.94,
                detail=f"decoded {len(matches)} percent escapes",
            )
        ]
    if _text(decoded) is None:
        return []
    payload = plausibility(decoded)
    if payload < 0.34:
        return []
    return [
        Candidate(
            transform="url_percent",
            label="URL / percent decode",
            data=decoded,
            confidence=_confidence(0.62, payload),
            detail=f"decoded {len(matches)} percent escapes",
        )
    ]


def decode_html(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    if not re.search(r"&(?:#[0-9]+|#x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);", text):
        return []
    decoded_text = html.unescape(text)
    if decoded_text == text:
        return []
    decoded = decoded_text.encode("utf-8")
    payload = plausibility(decoded)
    if payload < 0.34:
        return []
    return [
        Candidate(
            transform="html_entities",
            label="HTML entity decode",
            data=decoded,
            confidence=_confidence(0.70, payload),
            detail="decoded named/numeric HTML entities",
        )
    ]


def _numeric_chars(tokens: list[str], kind: str) -> str | None:
    chars: list[str] = []
    for token in tokens:
        try:
            if kind == "hex":
                value = int(token, 16)
            elif kind == "octal":
                value = int(token, 8)
            else:
                value = int(token, 10)
        except ValueError:
            return None
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            return None
        chars.append(chr(value))
    return "".join(chars)


def decode_char_codes(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None or not NUMERIC_SEQUENCE.fullmatch(text):
        return []
    tokens = re.findall(NUMERIC_TOKEN, text)
    if len(tokens) < 4:
        return []
    if all(token.lower().startswith("0x") for token in tokens):
        kind = "hex"
        transform = "char_codes_hex"
    elif all(re.fullmatch(r"0[0-7]+", token) for token in tokens):
        kind = "octal"
        transform = "char_codes_octal"
    else:
        kind = "decimal"
        transform = "char_codes_decimal"
    decoded_text = _numeric_chars(tokens, kind)
    if decoded_text is None or not decoded_text:
        return []
    decoded = decoded_text.encode("utf-8")
    if decoded == data:
        return []
    payload = plausibility(decoded)
    if payload < 0.34:
        return []
    label = {
        "hex": "Character-code decode (hex)",
        "octal": "Character-code decode (octal)",
        "decimal": "Character-code decode (decimal)",
    }[kind]
    return [
        Candidate(
            transform=transform,
            label=label,
            data=decoded,
            confidence=_confidence(0.50, payload),
            detail=f"decoded {len(tokens)} {kind} code points",
        )
    ]


def _replace_escapes(
    text: str,
    pattern: re.Pattern[str],
    base: int,
    minimum: int,
    transform: str,
    label: str,
) -> list[Candidate]:
    matches = list(pattern.finditer(text))
    if len(matches) < minimum:
        return []
    values = [int(match.group(1), base) for match in matches]
    if any(value > 0x10FFFF or 0xD800 <= value <= 0xDFFF for value in values):
        return []
    index = 0
    output: list[str] = []
    for match in matches:
        output.append(text[index : match.start()])
        output.append(chr(int(match.group(1), base)))
        index = match.end()
    output.append(text[index:])
    decoded_text = "".join(output)
    decoded = decoded_text.encode("utf-8")
    if decoded == text.encode("utf-8"):
        return []
    payload = plausibility(decoded)
    if payload < 0.34:
        return []
    return [
        Candidate(
            transform=transform,
            label=label,
            data=decoded,
            confidence=_confidence(0.60, payload, ceiling=0.93),
            detail=f"resolved {len(matches)} escape sequences",
        )
    ]


def decode_octal_escapes(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    return _replace_escapes(
        text,
        re.compile(r"\\([0-7]{1,3})"),
        8,
        4,
        "char_codes_octal",
        "Octal escape decode",
    )


def decode_hex_escapes(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    return _replace_escapes(
        text,
        re.compile(r"\\x([0-9A-Fa-f]{2})"),
        16,
        4,
        "hex_escapes",
        "Hex string-escape decode",
    )


def decode_unicode_escapes(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    return _replace_escapes(
        text,
        re.compile(r"\\u([0-9A-Fa-f]{4})"),
        16,
        2,
        "unicode_escapes",
        "Unicode escape decode",
    )


def decode_rot13(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None or not re.search(r"[A-Za-z]", text):
        return []
    decoded_text = text.translate(ROT13_TABLE)
    if decoded_text == text:
        return []
    before_english = english_likeness(text)
    after_english = english_likeness(decoded_text)
    before_structure = structure_score(text)
    after_structure = structure_score(decoded_text)
    if (
        after_english - before_english < 0.15
        and after_structure - before_structure < 0.35
    ):
        return []
    if after_english < 0.42 and after_structure < 0.55:
        return []
    payload = plausibility(decoded_text.encode("utf-8"))
    return [
        Candidate(
            transform="rot13",
            label="ROT13 decode",
            data=decoded_text.encode("utf-8"),
            confidence=_confidence(0.45, payload, ceiling=0.91),
            detail=f"English-likeness {before_english:.2f} -> {after_english:.2f}",
        )
    ]


def decode_reverse(data: bytes) -> list[Candidate]:
    text = _text(data)
    if text is None:
        return []
    stripped = text.strip()
    if len(stripped) < 6:
        return []
    decoded_text = stripped[::-1]
    if decoded_text == text:
        return []
    before_english = english_likeness(text)
    after_english = english_likeness(decoded_text)
    before_structure = structure_score(text)
    after_structure = structure_score(decoded_text)
    before_plausibility = plausibility(data)
    decoded = decoded_text.encode("utf-8")
    after_plausibility = plausibility(decoded)
    improvement = after_english - before_english
    structure_gain = after_structure - before_structure
    base64_gain = (
        after_plausibility > 0.85
        and before_plausibility < 0.55
        and looks_like_base64(decoded_text, min_length=12)
    )
    if improvement < 0.18 and structure_gain < 0.35 and not base64_gain:
        return []
    confidence = min(0.92, 0.55 + 0.35 * max(improvement, structure_gain, 0.0))
    return [
        Candidate(
            transform="reverse",
            label="Reverse string",
            data=decoded,
            confidence=round(confidence, 4),
            detail=f"English-likeness {before_english:.2f} -> {after_english:.2f}",
        )
    ]


def _inflate(
    data: bytes,
    wbits: int,
    transform: str,
    label: str,
    confidence: float,
) -> list[Candidate]:
    decompressor = zlib.decompressobj(wbits)
    try:
        output = decompressor.decompress(data, MAX_DECOMPRESSED)
        if decompressor.unconsumed_tail:
            return []
        output += decompressor.flush()
    except zlib.error:
        return []
    if len(output) > MAX_DECOMPRESSED or not decompressor.eof or not output:
        return []
    if output == data:
        return []
    ratio = len(output) / max(1, len(data))
    return [
        Candidate(
            transform=transform,
            label=label,
            data=output,
            confidence=confidence,
            detail=f"{len(data)} bytes -> {len(output)} bytes ({ratio:.1f}x)",
        )
    ]


def decode_gzip(data: bytes) -> list[Candidate]:
    if not data.startswith(b"\x1f\x8b"):
        return []
    return _inflate(data, 16 + zlib.MAX_WBITS, "gzip_inflate", "Gzip inflate", 0.97)


def decode_zlib(data: bytes) -> list[Candidate]:
    if len(data) < 2 or data.startswith(b"\x1f\x8b"):
        return []
    cmf, flg = data[0], data[1]
    if (cmf & 0x0F) != 8 or (cmf * 256 + flg) % 31 != 0 or cmf > 0x78:
        return []
    return _inflate(data, zlib.MAX_WBITS, "zlib_inflate", "Zlib inflate", 0.95)


def decode_xor(data: bytes) -> list[Candidate]:
    if len(data) < 8 or len(data) > MAX_XOR_BYTES:
        return []
    if is_compressed(data):
        return []
    if printable_ratio(data) >= 0.80:
        return []
    if len(set(data)) < 3 or shannon_entropy(data) < 2.0:
        return []
    text = _text(data)
    if text is not None and plausibility(data) >= 0.55:
        return []

    best_by_output: dict[bytes, tuple[float, int, bytes]] = {}
    for key in range(1, 256):
        output = bytes(byte ^ key for byte in data)
        score = xor_likeness(output)
        existing = best_by_output.get(output)
        if existing is None or score > existing[0] or (
            score == existing[0] and key < existing[1]
        ):
            best_by_output[output] = (score, key, output)

    ranked = sorted(best_by_output.values(), key=lambda item: (-item[0], item[1]))
    top = ranked[:XOR_KEY_COUNT]
    if not top or top[0][0] < MIN_XOR_SCORE:
        return []
    candidates: list[XORCandidate] = []
    for score, key, output in top:
        candidates.append(
            XORCandidate(
                key=key,
                output=display_bytes(output, limit=600),
                entropy=shannon_entropy(output),
                printable=printable_ratio(output),
                english=english_likeness(output.decode("latin-1")),
                confidence=round(score, 4),
            )
        )
    node_confidence = round(min(0.65, top[0][0] * 0.72), 4)
    return [
        Candidate(
            transform="xor_bruteforce",
            label="Single-byte XOR brute force",
            data=data,
            confidence=node_confidence,
            detail=f"256 keys scored; top {len(candidates)} shown; no auto-selection",
            stop_after=True,
            xor_candidates=candidates,
            notes=[
                "XOR is ambiguous by design: every candidate is listed, none is selected.",
                "Review printable ratio, English-likeness, and context before trusting a key.",
            ],
        )
    ]


DECODERS = (
    decode_gzip,
    decode_zlib,
    decode_base64,
    decode_hex,
    decode_url,
    decode_html,
    decode_char_codes,
    decode_octal_escapes,
    decode_hex_escapes,
    decode_unicode_escapes,
    decode_rot13,
    decode_reverse,
    decode_xor,
)


def decode_candidates(data: bytes) -> list[Candidate]:
    candidates: list[Candidate] = []
    for decoder in DECODERS:
        candidates.extend(decoder(data))
    return candidates

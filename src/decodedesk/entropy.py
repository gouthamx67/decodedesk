"""Entropy, plausibility, and English-likeness heuristics."""

from __future__ import annotations

import math
import re
from collections import Counter

DISPLAY_LIMIT = 12_000

SPACE_CHARS = {"\t", "\n", "\r"}

COMMON_WORDS = frozenset(
    """
    a about after again against all also am an and any are as ask at back be because
    been before being below between both but by call can change check code come command
    could day decode decodedesk did do does doing down each end even every example
    file find first for found from get give go good had has have he hello her here him
    his how i if in into is it its just know last layer like line list look made
    make many may me message might more most much must my new no not now number of off
    on once one only or other our out over own part path payload people please post
    powershell put read result run said same say script see send she should show so some
    stage still string such take than that the their them then there these they thing
    think this those through time to too tree try two under up url use used user very
    visit want was way we web well were what when where which while who why will with
    word work world would write yes you your download expression invoke object secret
    hidden meets note test tests report samples sample data text input output
    """.split()
)

TOP_BIGRAMS = frozenset(
    """
    th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha
    as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el
    ta la ns ge il tr un lo we wa ac mi id ou gh ly wh ss ee oo tt ff rr nn
    """.split()
)

EXPECTED_FREQ = {
    " ": 0.182,
    "e": 0.102,
    "t": 0.075,
    "a": 0.065,
    "o": 0.061,
    "i": 0.057,
    "n": 0.057,
    "s": 0.053,
    "h": 0.049,
    "r": 0.049,
    "d": 0.034,
    "l": 0.033,
    "u": 0.023,
    "c": 0.022,
    "m": 0.020,
    "f": 0.018,
    "w": 0.017,
    "g": 0.016,
    "p": 0.015,
    "y": 0.014,
    "b": 0.012,
    "v": 0.008,
    "k": 0.006,
    "x": 0.002,
    "j": 0.001,
    "q": 0.001,
    "z": 0.001,
}

URL_MARKER = re.compile(r"(?i)\b(?:https?|ftp)://")
PATH_MARKER = re.compile(r"(?i)(?:\b[A-Z]:\\|\\\\[A-Za-z0-9.$_-]+\\|%[A-Za-z_][A-Za-z0-9_]*%\\)")
REGISTRY_MARKER = re.compile(
    r"(?i)\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)\\"
)
PS_MARKER = re.compile(
    r"(?i)\b(?:iex|invoke-expression|powershell|pwsh|frombase64string|downloadstring|new-object)\b"
)
STRUCT_MARKER = re.compile(r"(?i)(?:<\?xml|<html|<script|\{[^{}]{0,200}\}|\[[^\[\]]{0,200}\])")


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for byte in data if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / len(data)


def text_printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for char in text if char.isprintable() or char in SPACE_CHARS)
    return printable / len(text)


def _has_bad_controls(text: str) -> bool:
    if not text:
        return True
    bad = sum(1 for char in text if not char.isprintable() and char not in SPACE_CHARS)
    return bad / len(text) > 0.02 or "\x00" in text


def decode_text(data: bytes) -> str | None:
    if not data:
        return ""
    if data.startswith(b"\xef\xbb\xbf"):
        try:
            text = data[3:].decode("utf-8")
        except UnicodeDecodeError:
            return None
        return None if _has_bad_controls(text) else text
    if data.startswith(b"\xff\xfe"):
        try:
            text = data[2:].decode("utf-16-le")
        except UnicodeDecodeError:
            return None
        return None if _has_bad_controls(text) else text
    if data.startswith(b"\xfe\xff"):
        try:
            text = data[2:].decode("utf-16-be")
        except UnicodeDecodeError:
            return None
        return None if _has_bad_controls(text) else text

    if len(data) >= 4 and len(data) % 2 == 0:
        odd_nulls = sum(1 for byte in data[1::2] if byte == 0) / (len(data) // 2)
        even_nulls = sum(1 for byte in data[0::2] if byte == 0) / (len(data) // 2)
        if odd_nulls > 0.45 and even_nulls < 0.15:
            try:
                text = data.decode("utf-16-le")
                if not _has_bad_controls(text):
                    return text
            except UnicodeDecodeError:
                pass
        if even_nulls > 0.45 and odd_nulls < 0.15:
            try:
                text = data.decode("utf-16-be")
                if not _has_bad_controls(text):
                    return text
            except UnicodeDecodeError:
                pass

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _has_bad_controls(text):
        return None
    return text


def display_bytes(data: bytes, limit: int = DISPLAY_LIMIT) -> str:
    text = decode_text(data)
    if text is not None:
        if len(text) > limit:
            return text[:limit] + f"\n... [{len(text)} characters total]"
        return text
    preview = " ".join(f"{byte:02x}" for byte in data[:64])
    suffix = " ..." if len(data) > 64 else ""
    return f"<binary {len(data)} bytes; hex: {preview}{suffix}>"


def _unigram_score(text: str) -> float:
    counts = Counter(char for char in text.lower() if char.isalpha() or char == " ")
    total = sum(counts.values())
    if not total:
        return 0.0
    score = 0.0
    for char, expected in EXPECTED_FREQ.items():
        observed = counts.get(char, 0) / total
        score += math.sqrt(expected * observed)
    return _clamp(score)


def _bigram_score(text: str) -> float:
    lowered = "".join(char for char in text.lower() if char.isalpha() or char == " ")
    if len(lowered) < 2:
        return 0.0
    total = len(lowered) - 1
    hits = sum(1 for index in range(total) if lowered[index : index + 2] in TOP_BIGRAMS)
    ratio = hits / total
    return _clamp(ratio / 0.30)


def english_likeness(text: str) -> float:
    if not text:
        return 0.0
    words = re.findall(r"[a-z]{2,}", text.lower())
    if not words:
        return 0.0
    hits = sum(1 for word in words if word in COMMON_WORDS) / len(words)
    unigram = _unigram_score(text)
    bigram = _bigram_score(text)
    score = 0.30 * unigram + 0.40 * bigram + 0.30 * hits
    return _clamp(score)


def structure_score(text: str) -> float:
    if not text:
        return 0.0
    if URL_MARKER.search(text):
        return 1.0
    if REGISTRY_MARKER.search(text) or PATH_MARKER.search(text):
        return 0.95
    if PS_MARKER.search(text):
        return 0.9
    if STRUCT_MARKER.search(text):
        return 0.8
    if len(text) >= 12 and re.search(r"[{}();=<>]", text):
        return 0.4
    return 0.0


def looks_like_base64(text: str, min_length: int = 8) -> bool:
    stripped = "".join(text.split())
    if len(stripped) < min_length or len(stripped) % 4 == 1:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/_=-]+", stripped):
        return False
    body = stripped.rstrip("=")
    if len(body) < min_length:
        return False
    if not any(char.isdigit() for char in body) and not any(
        char.isupper() for char in body
    ) and not any(char in "+/_-" for char in body) and "=" not in stripped:
        return False
    return True


def looks_like_hex(text: str, min_length: int = 8) -> bool:
    stripped = "".join(text.split())
    if stripped[:2].lower() == "0x":
        stripped = stripped[2:]
    return (
        len(stripped) >= min_length
        and len(stripped) % 2 == 0
        and re.fullmatch(r"[0-9A-Fa-f]+", stripped) is not None
    )


def is_compressed(data: bytes) -> bool:
    if data.startswith(b"\x1f\x8b"):
        return True
    if len(data) >= 2:
        cmf, flg = data[0], data[1]
        if (cmf & 0x0F) == 8 and (cmf * 256 + flg) % 31 == 0 and cmf <= 0x78:
            return True
    return False


def plausibility(data: bytes) -> float:
    if not data:
        return 0.0
    if is_compressed(data):
        return 1.0
    text = decode_text(data)
    if text is None:
        return min(0.25, printable_ratio(data) * 0.3)
    printable = text_printable_ratio(text)
    english = english_likeness(text)
    structure = structure_score(text)
    base64_hint = 0.85 if looks_like_base64(text, min_length=12) else 0.0
    hex_hint = 0.8 if looks_like_hex(text) else 0.0
    best = max(english, structure, base64_hint, hex_hint)
    length_factor = min(1.0, len(text) / 24)
    return _clamp(0.30 * printable + 0.50 * best + 0.20 * length_factor)


def xor_likeness(data: bytes) -> float:
    printable = printable_ratio(data)
    if printable < 0.35:
        return 0.0
    text = data.decode("latin-1")
    english = english_likeness(text)
    alpha = sum(1 for char in text if char.isalpha()) / max(1, len(text))
    return _clamp(0.50 * printable + 0.40 * english + 0.10 * min(1.0, alpha / 0.6))


def entropy_collapsed(data: bytes) -> bool:
    if len(data) < 2:
        return True
    if len(set(data)) == 1:
        return True
    return shannon_entropy(data) < 0.75

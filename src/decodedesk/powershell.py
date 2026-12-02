"""Static PowerShell deobfuscation. Scripts are analysed as text, never executed."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Callable

from .entropy import decode_text, text_printable_ratio

STR_SINGLE = r"'(?:''|[^'])*'"
STR_DOUBLE = r'"(?:`[\s\S]|[^"`])*"'
STR_ANY = rf"(?:{STR_SINGLE}|{STR_DOUBLE})"
STRING_ARG = rf"(?:{STR_ANY}|\d+)"

ENCODED_COMMAND_RE = re.compile(
    r"(?i)(?<!\S)(?P<flag>[-/](?:encodedcommand|enc|ec|e))(?=\s)"
    r"\s+(?:\"(?P<double>[^\"]+)\"|'(?P<single>[^']+)'|(?P<raw>[A-Za-z0-9+/=_-]{8,}))"
)
FROM_B64_WRAPPED_RE = re.compile(
    r"(?is)\[(?:System\.)?Text\.Encoding\]::(?P<enc>UTF8|Unicode|ASCII|Default)\.GetString\s*"
    r"\(\s*\[(?:System\.)?Convert\]::FromBase64String\s*\(\s*(?P<q>[\"'])"
    r"(?P<b64>[A-Za-z0-9+/=_\s-]+)(?P=q)\s*\)\s*\)"
)
FROM_B64_RE = re.compile(
    r"(?is)\[(?:System\.)?Convert\]::FromBase64String\s*\(\s*(?P<q>[\"'])"
    r"(?P<b64>[A-Za-z0-9+/=_\s-]+)(?P=q)\s*\)"
)
CHAR_TOKEN = r"(?:\[(?:System\.)?Char\]\s*(?:0[xX][0-9A-Fa-f]+|\d+))"
CHAR_SEQUENCE_RE = re.compile(
    rf"(?i){CHAR_TOKEN}(?:\s*\+\s*{CHAR_TOKEN})+"
)
CHAR_SINGLE_RE = re.compile(r"(?i)\[(?:System\.)?Char\]\s*(0[xX][0-9A-Fa-f]+|\d+)")
CHAR_ARRAY_RE = re.compile(
    r"(?is)\[(?:System\.)?Char\[\]\]\s*\(\s*(?P<body>[^()]*)\s*\)"
)
ARRAY_JOIN_RE = re.compile(
    rf"(?is)(?P<array>@?\(\s*(?:{STRING_ARG})(?:\s*,\s*(?:{STRING_ARG}))+\s*\))"
    rf"\s*-join\s*(?P<sep>{STR_ANY})?"
)
UNARY_JOIN_RE = re.compile(
    rf"(?is)-join\s*(?:@?\(\s*(?P<array>(?:{STRING_ARG})(?:\s*,\s*(?:{STRING_ARG}))*)\s*\))"
)
STRING_JOIN_RE = re.compile(
    rf"(?is)(?P<value>{STR_ANY})\s*-join\s*(?P<sep>{STR_ANY})"
)
CONCAT_RE = re.compile(rf"(?P<a>{STR_ANY})\s*\+\s*(?P<b>{STR_ANY})")
FORMAT_RE = re.compile(
    rf"(?is)(?P<fmt>{STR_ANY})\s*-f\s*(?P<args>{STRING_ARG}(?:\s*,\s*{STRING_ARG})+)"
)
REPLACE_RE = re.compile(
    rf"(?is)(?P<subj>{STR_ANY})\s*-(?P<case>c)?replace\s*(?P<pat>{STR_ANY})"
    rf"\s*,\s*(?P<rep>{STR_ANY})"
)
CALL_PAREN_RE = re.compile(rf"(?is)&\s*\(\s*(?P<value>{STR_ANY})\s*\)")
CALL_SIMPLE_RE = re.compile(rf"(?is)&\s*(?P<value>{STR_ANY})")
IEX_RE = re.compile(r"(?i)(?<![\w-])(?:iex|invoke-expression)(?![\w-])")
LAUNCHER_RE = re.compile(
    r"(?i)^\s*(?:\"?[A-Za-z]:\\[^\"\r\n]*\\powershell(?:\.exe)?\"?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b"
)
LAUNCHER_SWITCH_RE = re.compile(
    r"(?i)\s+-(?:nop|noprofile|noninteractive|nologo|windowstyle(?:\s+\w+)?|"
    r"executionpolicy(?:\s+\w+)?|command|c)\b"
)
INDICATOR_PATTERNS = (
    ("IEX", re.compile(r"(?i)(?<![\w-])(?:iex|invoke-expression)(?![\w-])")),
    (
        "EncodedCommand",
        re.compile(r"(?i)(?<![\w-])[-/](?:encodedcommand|enc|ec|e)(?![\w-])"),
    ),
    ("FromBase64String", re.compile(r"(?i)\[(?:System\.)?Convert\]::FromBase64String")),
    ("PowerShell launcher", re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b")),
    ("[char] construction", re.compile(r"(?i)\[(?:System\.)?Char\]")),
    ("-join", re.compile(r"(?i)(?<![\w-])-join(?![\w-])")),
    ("-f formatting", re.compile(rf"(?i)(?<![\w-])-f\s+{STR_ANY}")),
    ("-replace", re.compile(r"(?i)(?<![\w-])-c?replace(?![\w-])")),
)
BACKTICK_NOISE_RE = re.compile(r"[A-Za-z0-9_]`[A-Za-z0-9_$({[]")


def _snippet(text: str, limit: int = 280) -> str:
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit] + "..."


def _ps_unquote(literal: str) -> str:
    if literal.startswith("'") and literal.endswith("'"):
        return literal[1:-1].replace("''", "'")
    if not (literal.startswith('"') and literal.endswith('"')):
        return literal
    body = literal[1:-1]
    escapes = {
        "0": "\x00",
        "a": "\x07",
        "b": "\x08",
        "f": "\x0c",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\x0b",
        "`": "`",
        '"': '"',
        "$": "$",
        "\n": "",
        "\r": "",
    }
    output: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "`" and index + 1 < len(body):
            nxt = body[index + 1]
            output.append(escapes.get(nxt, nxt))
            index += 2
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _decode_base64_raw(value: str) -> bytes | None:
    normalized = "".join(value.split())
    body = normalized.rstrip("=")
    if not body or len(body) % 4 == 1:
        return None
    padded = body + "=" * ((4 - len(body) % 4) % 4)
    try:
        raw = base64.b64decode(
            padded.replace("-", "+").replace("_", "/"), validate=True
        )
    except (binascii.Error, ValueError):
        return None
    return raw or None


def _decode_base64_literal(value: str) -> tuple[str, str] | None:
    raw = _decode_base64_raw(value)
    if raw is None:
        return None
    if b"\x00" in raw:
        for encoding in ("utf-16-le", "utf-16-be"):
            try:
                text = raw.decode(encoding)
            except UnicodeDecodeError:
                continue
            if text_printable_ratio(text) >= 0.9:
                return text, encoding
    text = decode_text(raw)
    if text is not None:
        return text, "utf-8"
    for encoding in ("utf-16-le", "utf-16-be"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text_printable_ratio(text) >= 0.9:
            return text, encoding
    return None


def _decode_number(value: str) -> int:
    return int(value, 16) if value.lower().startswith("0x") else int(value, 10)


def _chars_from_numbers(values: list[str]) -> str | None:
    chars: list[str] = []
    for value in values:
        try:
            number = _decode_number(value)
        except ValueError:
            return None
        if number > 0x10FFFF or 0xD800 <= number <= 0xDFFF:
            return None
        chars.append(chr(number))
    return "".join(chars)


def _remove_noise_backticks(text: str) -> tuple[str, int]:
    output: list[str] = []
    removed = 0
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote == "'":
            output.append(char)
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    output.append("'")
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if quote == '"':
            if char == "`" and index + 1 < len(text):
                nxt = text[index + 1]
                if nxt in "0abfnrtv`\"$\n\r":
                    output.extend((char, nxt))
                else:
                    removed += 1
                    output.append(nxt)
                index += 2
                continue
            output.append(char)
            if char == '"':
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "`" and index + 1 < len(text):
            nxt = text[index + 1]
            if nxt in "`'":
                output.extend((char, nxt))
                index += 2
            elif nxt in "\r\n":
                removed += 1
                index += 1
            else:
                removed += 1
                output.append(nxt)
                index += 2
            continue
        output.append(char)
        index += 1
    return "".join(output), removed


def _resolve_char_sequences(text: str) -> tuple[str, int]:
    count = 0

    def replace_sequence(match: re.Match[str]) -> str:
        nonlocal count
        values = re.findall(
            r"(?i)\[(?:System\.)?Char\]\s*(0[xX][0-9A-Fa-f]+|\d+)", match.group(0)
        )
        resolved = _chars_from_numbers(values)
        if resolved is None:
            return match.group(0)
        count += 1
        return _ps_quote(resolved)

    text = CHAR_SEQUENCE_RE.sub(replace_sequence, text)

    def replace_single(match: re.Match[str]) -> str:
        nonlocal count
        resolved = _chars_from_numbers([match.group(1)])
        if resolved is None:
            return match.group(0)
        count += 1
        return _ps_quote(resolved)

    text = CHAR_SINGLE_RE.sub(replace_single, text)
    return text, count


def _resolve_char_arrays(text: str) -> tuple[str, int]:
    count = 0

    def replace_array(match: re.Match[str]) -> str:
        nonlocal count
        body = match.group("body").strip()
        if not body:
            return match.group(0)
        values = [item.strip() for item in body.split(",")]
        if not values or not all(
            re.fullmatch(r"(?:0[xX][0-9A-Fa-f]+|\d+)", item) for item in values
        ):
            return match.group(0)
        resolved = _chars_from_numbers(values)
        if resolved is None:
            return match.group(0)
        count += 1
        return _ps_quote(resolved)

    return CHAR_ARRAY_RE.sub(replace_array, text), count


def _resolve_joins(text: str) -> tuple[str, int]:
    count = 0

    def replace_array(match: re.Match[str]) -> str:
        nonlocal count
        body = match.group("array").strip()
        if body.startswith("@("):
            body = body[2:-1]
        elif body.startswith("("):
            body = body[1:-1]
        items = [item.strip() for item in body.split(",")]
        values: list[str] = []
        for item in items:
            if re.fullmatch(STR_ANY, item, re.IGNORECASE):
                values.append(_ps_unquote(item))
            elif re.fullmatch(r"\d+", item):
                values.append(item)
            else:
                return match.group(0)
        separator = _ps_unquote(match.group("sep")) if match.group("sep") else ""
        count += 1
        return _ps_quote(separator.join(values))

    text = ARRAY_JOIN_RE.sub(replace_array, text)

    def replace_unary(match: re.Match[str]) -> str:
        nonlocal count
        body = match.group("array")
        items = [item.strip() for item in body.split(",")]
        values: list[str] = []
        for item in items:
            if re.fullmatch(STR_ANY, item, re.IGNORECASE):
                values.append(_ps_unquote(item))
            elif re.fullmatch(r"\d+", item):
                values.append(item)
            else:
                return match.group(0)
        count += 1
        return _ps_quote("".join(values))

    text = UNARY_JOIN_RE.sub(replace_unary, text)

    def replace_string(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return _ps_quote(_ps_unquote(match.group("value")))

    text = STRING_JOIN_RE.sub(replace_string, text)
    return text, count


def _resolve_concats(text: str) -> tuple[str, int]:
    count = 0
    for _ in range(32):
        new_text, replacements = CONCAT_RE.subn(
            lambda match: _ps_quote(
                _ps_unquote(match.group("a")) + _ps_unquote(match.group("b"))
            ),
            text,
        )
        if replacements == 0:
            break
        count += replacements
        text = new_text
    return text, count


def _resolve_formats(text: str) -> tuple[str, int]:
    count = 0

    def replace_format(match: re.Match[str]) -> str:
        nonlocal count
        template = _ps_unquote(match.group("fmt"))
        args: list[Any] = []
        for item in re.split(r"\s*,\s*", match.group("args")):
            item = item.strip()
            if re.fullmatch(STR_ANY, item, re.IGNORECASE):
                args.append(_ps_unquote(item))
            elif re.fullmatch(r"\d+", item):
                args.append(int(item))
            else:
                return match.group(0)
        try:
            result = template.format(*args)
        except (IndexError, KeyError, ValueError):
            return match.group(0)
        count += 1
        return _ps_quote(result)

    return FORMAT_RE.sub(replace_format, text), count


def _resolve_replaces(text: str) -> tuple[str, int]:
    count = 0

    def replace_rule(match: re.Match[str]) -> str:
        nonlocal count
        subject = _ps_unquote(match.group("subj"))
        pattern = _ps_unquote(match.group("pat"))
        replacement = _ps_unquote(match.group("rep"))
        if len(subject) > 50_000:
            return match.group(0)
        flags = 0 if match.group("case") else re.IGNORECASE
        try:
            result = re.sub(pattern, lambda _: replacement, subject, flags=flags)
        except re.error:
            return match.group(0)
        if result == subject or len(result) > 50_000:
            return match.group(0)
        count += 1
        return _ps_quote(result)

    return REPLACE_RE.sub(replace_rule, text), count


def _resolve_call_operators(text: str) -> tuple[str, int]:
    count = 0

    def replace_call(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return _ps_unquote(match.group("value"))

    text = CALL_PAREN_RE.sub(replace_call, text)
    text = CALL_SIMPLE_RE.sub(replace_call, text)
    return text, count


def _find_matching_paren(text: str, start: int) -> int | None:
    depth = 0
    quote: str | None = None
    index = start
    while index < len(text):
        char = text[index]
        if quote == "'":
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if quote == '"':
            if char == "`":
                index += 2
                continue
            if char == '"':
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _consume_member_chain(text: str, start: int) -> int:
    index = start
    while True:
        probe = index
        while probe < len(text) and text[probe].isspace():
            probe += 1
        if probe >= len(text) or text[probe] != ".":
            return index
        match = re.match(r"\.[A-Za-z_]\w*", text[probe:])
        if not match:
            return index
        probe += match.end()
        skip = probe
        while skip < len(text) and text[skip].isspace():
            skip += 1
        if skip < len(text) and text[skip] == "(":
            close = _find_matching_paren(text, skip)
            if close is None:
                return probe
            index = close + 1
        else:
            index = probe


def _unwrap_iex(text: str) -> tuple[str, int, str | None]:
    count = 0
    warning: str | None = None
    for _ in range(12):
        match = IEX_RE.search(text)
        if not match:
            break
        cursor = match.end()
        while cursor < len(text) and text[cursor].isspace():
            cursor += 1
        if cursor >= len(text):
            warning = "IEX appears without an argument; left unchanged."
            break
        if text[cursor] == "(":
            close = _find_matching_paren(text, cursor)
            if close is None:
                warning = "Unbalanced parentheses after IEX; left unchanged."
                break
            end = _consume_member_chain(text, close + 1)
            argument = text[cursor:end].strip()
            if end == close + 1:
                inner = text[cursor + 1 : close].strip()
            else:
                inner = argument
            if re.fullmatch(STR_ANY, inner, re.IGNORECASE):
                inner = _ps_unquote(inner)
            replacement = inner
        elif re.match(STR_ANY, text[cursor:], re.IGNORECASE):
            literal_match = re.match(STR_ANY, text[cursor:], re.IGNORECASE)
            assert literal_match is not None
            end = cursor + literal_match.end()
            replacement = _ps_unquote(literal_match.group(0))
        else:
            warning = "IEX argument is dynamic; static unwrapping stopped."
            break
        text = text[: match.start()] + replacement + text[end:]
        count += 1
    return text, count, warning


def _strip_launcher(text: str) -> tuple[str, int]:
    match = LAUNCHER_RE.match(text)
    if not match:
        return text, 0
    remainder = text[match.end() :]
    previous = None
    while remainder != previous:
        previous = remainder
        remainder = LAUNCHER_SWITCH_RE.sub("", remainder, count=1)
    remainder = remainder.lstrip()
    if not remainder:
        return text, 0
    return remainder, 1


def detect_indicators(text: str) -> list[str]:
    indicators: list[str] = []
    for name, pattern in INDICATOR_PATTERNS:
        if pattern.search(text):
            indicators.append(name)
    if BACKTICK_NOISE_RE.search(text):
        indicators.append("Backtick insertion")
    return indicators


def looks_like_powershell(text: str) -> bool:
    indicators = detect_indicators(text)
    if not indicators:
        return False
    strong = {
        "IEX",
        "EncodedCommand",
        "FromBase64String",
        "PowerShell launcher",
        "[char] construction",
        "-join",
        "-f formatting",
        "-replace",
    }
    content = set(indicators) - {"PowerShell launcher", "Backtick insertion"}
    if any(item in strong for item in content):
        return True
    return "Backtick insertion" in indicators and bool(
        re.search(r"(?i)\b(?:cmd|http|download|invoke)\b", text)
    )


def deobfuscate(text: str) -> dict[str, Any]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    working = normalized
    steps: list[dict[str, Any]] = []
    warnings: list[str] = []
    consumed_base64: list[str] = []

    def add_step(
        action: str,
        explanation: str,
        before: str,
        after: str,
        consumed: list[str] | None = None,
    ) -> None:
        if before == after:
            return
        steps.append(
            {
                "step": len(steps) + 1,
                "action": action,
                "explanation": explanation,
                "before": _snippet(before),
                "after": _snippet(after),
            }
        )
        if consumed:
            for value in consumed:
                if value not in consumed_base64:
                    consumed_base64.append(value)

    def run_helper(
        action: str,
        explanation: str,
        helper: Callable[[str], tuple[str, int]],
    ) -> None:
        nonlocal working
        before = working
        after, count = helper(working)
        if count and after != before:
            add_step(action, explanation.format(count=count), before, after)
            working = after

    for _ in range(10):
        changed_round = False
        before_round = working

        def replace_encoded(match: re.Match[str]) -> str:
            nonlocal changed_round
            value = (
                match.group("double") or match.group("single") or match.group("raw") or ""
            )
            decoded = _decode_base64_literal(value)
            if decoded is None:
                return match.group(0)
            decoded_text, encoding = decoded
            changed_round = True
            consumed_base64.append("".join(value.split()))
            add_step(
                "decode_encoded_command",
                f"Decoded -EncodedCommand payload as base64/{encoding}.",
                match.group(0),
                decoded_text,
            )
            return decoded_text

        working = ENCODED_COMMAND_RE.sub(replace_encoded, working)

        def replace_wrapped(match: re.Match[str]) -> str:
            nonlocal changed_round
            decoded = _decode_base64_literal(match.group("b64"))
            if decoded is None:
                return match.group(0)
            decoded_text, _ = decoded
            encoding = match.group("enc").upper()
            raw = _decode_base64_raw(match.group("b64"))
            if raw is None:
                return match.group(0)
            encodings = {
                "UTF8": "utf-8",
                "UNICODE": "utf-16-le",
                "ASCII": "ascii",
                "DEFAULT": "utf-8",
            }
            try:
                text = raw.decode(encodings.get(encoding, "utf-8"), errors="replace")
            except (LookupError, ValueError):
                text = decoded_text
            changed_round = True
            consumed_base64.append("".join(match.group("b64").split()))
            replacement = _ps_quote(text)
            add_step(
                "decode_frombase64_encoding",
                f"Decoded base64 inside [Text.Encoding]::{encoding}.GetString().",
                match.group(0),
                replacement,
            )
            return replacement

        working = FROM_B64_WRAPPED_RE.sub(replace_wrapped, working)

        def replace_plain(match: re.Match[str]) -> str:
            nonlocal changed_round
            decoded = _decode_base64_literal(match.group("b64"))
            if decoded is None:
                return match.group(0)
            decoded_text, encoding = decoded
            changed_round = True
            consumed_base64.append("".join(match.group("b64").split()))
            replacement = _ps_quote(decoded_text)
            add_step(
                "decode_frombase64",
                f"Decoded [Convert]::FromBase64String payload as {encoding}.",
                match.group(0),
                replacement,
            )
            return replacement

        working = FROM_B64_RE.sub(replace_plain, working)

        before = working
        after, removed = _remove_noise_backticks(working)
        if removed and after != before:
            add_step(
                "remove_backticks",
                f"Removed {removed} noise backtick escape(s) inserted inside tokens.",
                before,
                after,
            )
            working = after
            changed_round = True

        run_helper(
            "resolve_char_codes",
            "Resolved {count} [char] code-point expression(s).",
            _resolve_char_sequences,
        )
        run_helper(
            "resolve_char_arrays",
            "Resolved {count} [char[]] array literal(s).",
            _resolve_char_arrays,
        )
        run_helper(
            "resolve_concatenation",
            "Folded {count} adjacent string '+' operation(s).",
            _resolve_concats,
        )
        run_helper(
            "resolve_join",
            "Resolved {count} -join expression(s).",
            _resolve_joins,
        )
        run_helper(
            "resolve_format",
            "Evaluated {count} -f format string expression(s).",
            _resolve_formats,
        )
        run_helper(
            "resolve_replace",
            "Applied {count} -replace noise-removal rule(s).",
            _resolve_replaces,
        )
        run_helper(
            "resolve_call_operator",
            "Removed {count} call operator around constant string(s).",
            _resolve_call_operators,
        )

        before = working
        after, count, warning = _unwrap_iex(working)
        if count and after != before:
            add_step(
                "unwrap_iex",
                f"Unwrapped {count} IEX/Invoke-Expression layer(s); content shown, not executed.",
                before,
                after,
            )
            working = after
            changed_round = True
        if warning and warning not in warnings:
            warnings.append(warning)

        before = working
        after, count = _strip_launcher(working)
        if count and after != before:
            add_step(
                "strip_launcher",
                "Removed the PowerShell launcher and non-executing wrapper flags.",
                before,
                after,
            )
            working = after
            changed_round = True

        if not changed_round and working == before_round:
            break

    return {
        "cleaned_script": working,
        "transforms": steps,
        "warnings": warnings,
        "detected_indicators": detect_indicators(normalized),
        "consumed_base64": consumed_base64,
        "transformed": bool(steps),
    }

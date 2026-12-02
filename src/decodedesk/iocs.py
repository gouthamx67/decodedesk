"""Indicator-of-compromise extraction over decoded layers."""

from __future__ import annotations

import base64
import binascii
import re

from .entropy import (
    decode_text,
    is_compressed,
    plausibility,
    text_printable_ratio,
)
from .models import IOC

TLDS = (
    "com|net|org|io|co|uk|de|ru|cn|info|biz|xyz|top|online|site|club|live|app|dev|"
    "cloud|us|in|eu|me|tv|cc|ws|shop|store|tech|ai|finance|gov|edu|mil|onion|"
    "pro|mobi|name|travel|museum|aero|asia|cat|jobs|tel|int|link|click|download|"
    "host|press|space|website|fun|icu|vip|work|zone|support|services|solutions"
)

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`\)\]}]+")
DOMAIN_RE = re.compile(
    rf"(?i)(?<![@\w.%-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{TLDS})\b"
)
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b")
SHA256_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
SHA1_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
MD5_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])")
WINDOWS_PATH_QUOTED_RE = re.compile(
    r"(?is)(?P<q>[\"'])(?P<path>(?:[A-Z]:\\|%[A-Za-z_][A-Za-z0-9_]*%\\)[^\r\n\"'<>|]+)(?P=q)"
)
WINDOWS_PATH_RE = re.compile(
    r"(?i)(?<![\w%])(?:[A-Z]:\\|%[A-Za-z_][A-Za-z0-9_]*%\\)[^\s\r\n\"'<>|]+"
)
UNC_PATH_QUOTED_RE = re.compile(
    r"(?is)(?P<q>[\"'])(?P<path>\\\\[A-Za-z0-9._$-]+(?:\\[^\r\n\"'<>|]+)+)(?P=q)"
)
UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9._$-]+(?:\\[^\s\"'<>|]+)+")
REGISTRY_RE = re.compile(
    r"(?i)\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|"
    r"HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)(?:\\[^\s\"'<>|]+)+"
)
BASE64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{41,}={0,2})(?![A-Za-z0-9+/_=-])"
)

TYPE_ORDER = {
    "url": 0,
    "domain": 1,
    "ipv4": 2,
    "sha256": 3,
    "sha1": 4,
    "md5": 5,
    "email": 6,
    "windows_path": 7,
    "registry_key": 8,
    "base64_blob": 9,
}


def _trim(value: str) -> str:
    return value.strip().rstrip(" \t\r\n.,;:!?)]}\"'")


def _is_valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        if int(part) > 255:
            return False
    return True


def _normalize_b64(value: str) -> str:
    return "".join(value.split())


def _valid_base64_blob(value: str) -> bool:
    normalized = _normalize_b64(value)
    if len(normalized) <= 40:
        return False
    if re.fullmatch(r"[0-9A-Fa-f]+", normalized):
        return False
    if not re.search(r"[A-Z]", normalized) or not re.search(r"[a-z]", normalized):
        return False
    body = normalized.rstrip("=")
    if len(body) % 4 == 1:
        return False
    padded = body + "=" * ((4 - len(body) % 4) % 4)
    try:
        decoded = base64.b64decode(
            padded.replace("-", "+").replace("_", "/"), validate=True
        )
    except (binascii.Error, ValueError):
        return False
    if not decoded:
        return False
    if is_compressed(decoded):
        return True
    text = decode_text(decoded)
    if text is not None and text_printable_ratio(text) >= 0.70:
        return True
    return plausibility(decoded) >= 0.62


def extract_iocs(
    data: bytes,
    layer: str,
    *,
    skip_base64: set[str] | None = None,
    skip_hashes: bool = False,
) -> list[IOC]:
    text = decode_text(data)
    if text is None:
        return []
    skip_base64 = skip_base64 or set()
    found: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    def add(ioc_type: str, value: str) -> None:
        value = _trim(value)
        if not value:
            return
        key_value = (
            value.casefold()
            if ioc_type in {"domain", "email", "md5", "sha1", "sha256", "registry_key"}
            else value
        )
        key = (ioc_type, key_value)
        if key in seen:
            return
        seen.add(key)
        found.append(IOC(type=ioc_type, value=value, layers=[layer]))

    for match in URL_RE.finditer(text):
        add("url", match.group(0))

    for match in DOMAIN_RE.finditer(text):
        add("domain", match.group(0))

    for match in IPV4_RE.finditer(text):
        if _is_valid_ipv4(match.group(0)):
            add("ipv4", match.group(0))

    for match in EMAIL_RE.finditer(text):
        add("email", match.group(0))

    hashes: set[str] = set()
    if not skip_hashes:
        for pattern, ioc_type in (
            (SHA256_RE, "sha256"),
            (SHA1_RE, "sha1"),
            (MD5_RE, "md5"),
        ):
            for match in pattern.finditer(text):
                hashes.add(match.group(0).casefold())
                add(ioc_type, match.group(0))

    for match in WINDOWS_PATH_QUOTED_RE.finditer(text):
        value = _trim(match.group("path"))
        if "\\" in value and len(value) >= 4:
            add("windows_path", value)

    for match in WINDOWS_PATH_RE.finditer(text):
        value = _trim(match.group(0))
        if "\\" in value and len(value) >= 4 and not any(
            existing.value.startswith(value + " ")
            for existing in found
            if existing.type == "windows_path"
        ):
            add("windows_path", value)

    for match in UNC_PATH_QUOTED_RE.finditer(text):
        value = _trim(match.group("path"))
        if len(value) >= 5:
            add("windows_path", value)

    for match in UNC_PATH_RE.finditer(text):
        value = _trim(match.group(0))
        if len(value) >= 5 and not any(
            existing.value.startswith(value + " ")
            for existing in found
            if existing.type == "windows_path"
        ):
            add("windows_path", value)

    for match in REGISTRY_RE.finditer(text):
        add("registry_key", match.group(0))

    for match in BASE64_RE.finditer(text):
        value = match.group(1)
        normalized = _normalize_b64(value)
        if normalized in skip_base64:
            continue
        if normalized.casefold() in hashes:
            continue
        if not _valid_base64_blob(value):
            continue
        add("base64_blob", value)

    return found


def merge_iocs(entries: list[tuple[int, IOC]]) -> list[IOC]:
    merged: dict[tuple[str, str], IOC] = {}
    order: dict[tuple[str, str], int] = {}
    for position, ioc in sorted(entries, key=lambda item: item[0]):
        key_value = (
            ioc.value.casefold()
            if ioc.type
            in {"domain", "email", "md5", "sha1", "sha256", "registry_key"}
            else ioc.value
        )
        key = (ioc.type, key_value)
        if key not in merged:
            merged[key] = IOC(
                type=ioc.type,
                value=ioc.value,
                layers=list(ioc.layers),
                first_seen=position,
            )
            order[key] = position
        else:
            for layer in ioc.layers:
                if layer not in merged[key].layers:
                    merged[key].layers.append(layer)
    items = list(merged.values())
    items.sort(
        key=lambda ioc: (
            order[(ioc.type, ioc.value.casefold() if ioc.type in {"domain", "email", "md5", "sha1", "sha256", "registry_key"} else ioc.value)],
            TYPE_ORDER.get(ioc.type, 99),
            ioc.value.casefold(),
        )
    )
    return items

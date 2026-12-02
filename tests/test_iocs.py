"""IOC extraction, validation, and layer merging."""

from __future__ import annotations

import base64

from decodedesk.iocs import extract_iocs, merge_iocs
from decodedesk.models import IOC


def _values(entries, ioc_type: str) -> list[str]:
    return [entry.value for entry in entries if entry.type == ioc_type]


def test_extracts_common_indicator_types() -> None:
    blob = base64.b64encode(b"this is a long plausible base64 payload for testing").decode()
    text = (
        "Visit https://example.org/a?b=1 and http://bad.example.net/x from "
        "203.0.113.9. Mail analyst@example.org. "
        "SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08. "
        'Path "C:\\Program Files\\Bad App\\payload.exe" and UNC '
        '"\\\\server\\share\\tools\\x.exe". '
        "Registry HKLM\\Software\\Microsoft\\Run. "
        f"Blob {blob}"
    )
    found = extract_iocs(text.encode(), "0:input")
    assert "https://example.org/a?b=1" in _values(found, "url")
    assert "bad.example.net" in _values(found, "domain")
    assert "203.0.113.9" in _values(found, "ipv4")
    assert "analyst@example.org" in _values(found, "email")
    assert "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" in _values(found, "sha256")
    assert "C:\\Program Files\\Bad App\\payload.exe" in _values(found, "windows_path")
    assert "\\\\server\\share\\tools\\x.exe" in _values(found, "windows_path")
    assert "HKLM\\Software\\Microsoft\\Run" in _values(found, "registry_key")
    assert blob in _values(found, "base64_blob")


def test_domain_regex_ignores_percent_escape_fragments() -> None:
    found = extract_iocs(b"https%3A%2F%2Fexample.org%2Fsearch", "0:input")
    assert _values(found, "domain") == []


def test_unquoted_path_stops_at_prose() -> None:
    found = extract_iocs(
        b"Path C:\\Windows\\Temp\\invoice.exe and https://example.org/x",
        "0:input",
    )
    assert _values(found, "windows_path") == ["C:\\Windows\\Temp\\invoice.exe"]


def test_quoted_path_keeps_spaces() -> None:
    found = extract_iocs(b"'C:\\Program Files\\Acme\\agent.exe'", "0:input")
    assert _values(found, "windows_path") == ["C:\\Program Files\\Acme\\agent.exe"]


def test_base64_blob_requires_plausible_payload() -> None:
    encoded = base64.b64encode(bytes(range(0, 60)))
    assert _values(extract_iocs(encoded, "0:input"), "base64_blob") == []


def test_merge_deduplicates_and_keeps_layers_in_order() -> None:
    first = IOC(type="domain", value="Example.org", layers=["0:input"], first_seen=0)
    duplicate = IOC(type="domain", value="example.org", layers=["1:base64"], first_seen=2)
    url = IOC(type="url", value="https://example.org/a", layers=["1:base64"], first_seen=1)
    merged = merge_iocs([(0, first), (2, duplicate), (1, url)])
    assert [item.type for item in merged] == ["domain", "url"]
    domain = merged[0]
    assert domain.value == "Example.org"
    assert domain.layers == ["0:input", "1:base64"]
    assert domain.first_seen == 0

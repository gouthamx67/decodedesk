"""FastAPI endpoints, security headers, and offline UI."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from decodedesk.server import create_app

client = TestClient(create_app())
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_health() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "1.0.0", "offline": True}


def test_ui_is_self_contained_and_hardened() -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "DecodeDesk" in response.text
    assert "https://" not in response.text
    assert response.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_ui_examples_match_real_fixtures() -> None:
    html = client.get("/").text
    expected = {
        "b64gzip": "chain_b64_gzip.txt",
        "hexb64": "chain_hex_b64.txt",
        "psenc": "chain_url_ps.txt",
    }
    for key, name in expected.items():
        match = re.search(rf'{key}: (".*?")(?:,|\n)', html)
        assert match is not None
        assert json.loads(match.group(1)) == (FIXTURES / name).read_text().strip()


def test_decode_endpoint() -> None:
    response = client.post(
        "/api/decode",
        json={"input": "SGVsbG8sIHdvcmxkIQ==", "depth": 4},
    )
    assert response.status_code == 200
    payload = response.json()
    assert set(payload) == {"input", "tree", "iocs", "entropy_summary"}
    assert payload["tree"]["children"][0]["output"] == "Hello, world!"
    assert response.headers["cache-control"] == "no-store"


def test_chain_endpoint_iocs() -> None:
    response = client.post(
        "/api/decode",
        json={"input": "534756344948526f5a573467596d467a5a5459304f69426f64485277637a6f764c325634595731776247557562334a6e4c32356c6333526c5a434268626d516759575274615735415a586868625842735a5335755a58513d", "depth": 5},
    )
    assert response.status_code == 200
    values = {item["value"] for item in response.json()["iocs"]}
    assert "admin@example.net" in values


def test_markdown_endpoint() -> None:
    response = client.post(
        "/api/markdown",
        json={"input": "powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "powershell": False},
    )
    assert response.status_code == 200
    assert response.json()["markdown"].startswith("# DecodeDesk report")


def test_powershell_toggle() -> None:
    request = {
        "input": "& ([char]73 + [char]69 + [char]88) ('Write-Output pwned')",
        "depth": 5,
        "powershell": False,
    }
    response = client.post("/api/decode", json=request)
    assert response.status_code == 200
    assert response.json()["entropy_summary"]["powershell_cleaned"] is False


def test_empty_input_rejected() -> None:
    response = client.post("/api/decode", json={"input": ""})
    assert response.status_code == 422


def test_docs_and_openapi_are_disabled() -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404

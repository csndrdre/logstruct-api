"""Automated tests for LogStruct Micro-API."""

from __future__ import annotations

import io
import json
import pytest
from fastapi.testclient import TestClient

from app import billing
from app.main import app
from app.security import reset_rate_limits

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in ("API_KEYS", "RAPIDAPI_PROXY_SECRET", "PAY_TO_BASE_ADDRESS", "PAYPAL_CLIENT_ID", "PAYPAL_CLIENT_SECRET", "TOKEN_SIGNING_SECRET", "RATE_LIMIT_RPM", "DEMO_RATE_LIMIT_RPM"):
        monkeypatch.delenv(v, raising=False)
    reset_rate_limits()


def test_parse_mixed_logs_and_stats():
    logs = (
        '203.0.113.42 - - [25/Dec/2026:14:20:01 +0000] "POST /v1/pay HTTP/1.1" 502 182 "-" "curl/8.4" 412.5ms\n'
        '2026-12-25T14:20:02Z ERROR [billing] Failed user=alice@acme.io retries=3\n'
        '{"level":"info","msg":"recovered","status":200,"latency_ms":18.5}\n'
    )
    r = client.post("/v1/parse-logs", json={"log_text": logs, "redact_pii": True})
    assert r.status_code == 200
    d = r.json()
    assert d["summary"]["total_lines_parsed"] == 3
    assert d["summary"]["level_counts"]["ERROR"] == 2
    assert d["summary"]["latency_ms"]["max"] == 412.5
    assert "[REDACTED_EMAIL]" in d["entries"][1]["message"]


def test_extract_entities_and_redos_guard():
    text = "Invoice INV-2026-881 due 2026-12-31 for $149.50 USD. Contact billing@acme.io from 198.51.100.7 or https://acme.io/pay."
    r = client.post("/v1/extract-entities", json={"text": text, "custom_pattern": r"INV-\d{4}-\d+"})
    assert r.status_code == 200
    e = r.json()["entities"]
    assert "billing@acme.io" in e["emails"]
    assert "INV-2026-881" in e["invoice_or_order_ids"]
    assert e["money_amounts"][0]["value"] == 149.5
    assert e["custom_matches"] == ["INV-2026-881"]

    # Nested quantifier ReDoS pattern rejected
    bad = client.post("/v1/extract-entities", json={"text": "aaaa", "custom_pattern": "(a+)+b"})
    assert bad.status_code == 400


def test_usdc_claim_unlocks_production_endpoint(monkeypatch):
    pay_to = "0x314DA6322525A9fD545bA43f06c5e71fC32c061f"
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", pay_to)
    monkeypatch.setenv("TOKEN_SIGNING_SECRET", "lstr-test-secret")

    assert client.post("/v1/parse-logs", json={"log_text": "hello"}).status_code == 402

    to_topic = "0x" + pay_to.lower().removeprefix("0x").rjust(64, "0")
    class FakeResp:
        def __init__(self, obj): self._buf = io.BytesIO(json.dumps(obj).encode("utf-8"))
        def read(self): return self._buf.read()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(billing.urllib.request, "urlopen", lambda req, timeout=15: FakeResp({
        "result": {"status": "0x1", "logs": [{"address": billing.BASE_USDC_CONTRACT, "topics": [billing.ERC20_TRANSFER_TOPIC, "0x" + "00"*32, to_topic], "data": hex(10_000_000)}]}
    }))

    claim = client.post("/v1/billing/usdc/claim", json={"tx_hash": "0x" + "44" * 32})
    assert claim.status_code == 200
    key = claim.json()["api_key"]
    assert key.startswith("lstr_v1.")
    assert client.post("/v1/parse-logs", json={"log_text": "hello"}, headers={"X-API-Key": key}).status_code == 200

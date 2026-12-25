"""
LogStruct Micro-API v0.1.0 — Deterministic Server Log Parser & Structured Entity Extractor.
"""

from __future__ import annotations

import os
import urllib.error
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.billing import (
    capture_paypal_order,
    create_paypal_order,
    get_pack_price_usd,
    get_paypal_env,
    is_paypal_configured,
    verify_base_usdc_tx_and_issue_key,
)
from app.parser import extract_entities, parse_logs
from app.security import DEMO_MAX_BYTES, MAX_TEXT_BYTES, get_auth_mode, get_payment_info, has_valid_alt_auth, verify_access, verify_demo_access
from app.mcp_http import McpPromptDef, McpToolDef, mount_mcp_http
from app.x402 import X402PaymentMiddleware, X402RouteSpec, openapi_x_payment_info

app = FastAPI(
    title="LogStruct Micro-API",
    version="0.5.0",
    description=(
        "Parse server logs (Nginx/Apache, Syslog, JSONL, key=value, app logs) into structured JSON with error rates "
        "and p95 latency stats, or extract business entities (money amounts, invoice IDs, emails, URLs, IPs, dates) "
        "from messy text. Deterministic, zero LLM cost. For binary PDF OCR, use a PDF OCR service instead."
    ),
)

X402_ROUTES = {
    ("POST", "/v1/parse-logs"): X402RouteSpec(
        method="POST",
        path="/v1/parse-logs",
        description=(
            "Parse mixed Nginx/Apache, Syslog, JSONL, key=value, and app logs into structured JSON entries plus error rate and p95 latency summary. "
            "Takes log_text and optional redact_pii. For unstructured invoice/email entity extraction, use POST /v1/extract-entities instead."
        ),
        input_example={"log_text": '2026-12-25T14:20:02Z ERROR [billing] timeout retries=3\n', "redact_pii": True},
        output_example={"summary": {"total_lines_parsed": 1, "error_rate_percent": 100.0}, "entries": [{"level": "ERROR", "component": "billing"}]},
        input_schema={"type": "object", "properties": {"log_text": {"type": "string"}, "redact_pii": {"type": "boolean"}}, "required": ["log_text"]},
    ),
    ("POST", "/v1/extract-entities"): X402RouteSpec(
        method="POST",
        path="/v1/extract-entities",
        description=(
            "Extract structured business entities (money amounts, invoice IDs, emails, URLs, IPv4, dates, UUIDs, semver, masked cards) and optional safe custom regex from raw text. "
            "Takes text and optional custom_pattern. For server log line parsing, use POST /v1/parse-logs instead."
        ),
        input_example={"text": "Invoice INV-2026-881 due for $149.50 to billing@acme.io"},
        output_example={"counts": {"emails": 1, "money_amounts": 1}, "entities": {"emails": ["billing@acme.io"], "money_amounts": [{"currency": "USD", "value": 149.5}]}},
        input_schema={"type": "object", "properties": {"text": {"type": "string"}, "custom_pattern": {"type": "string"}}, "required": ["text"]},
    ),
}
app.add_middleware(X402PaymentMiddleware, routes=X402_ROUTES, has_alt_auth=has_valid_alt_auth)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "Mcp-Session-Id"],
)

STOREFRONT_URL = "https://csndrdre.github.io/agent-toolbox-mcp/"
ALLOWED_CHECKOUT_BASES = ("https://csndrdre.github.io/agent-toolbox-mcp",)


def _resolve_checkout_base(request: Request, return_base: str | None) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    if return_base:
        rb = return_base.strip().rstrip("/")
        if any(rb == allowed or rb.startswith(allowed + "/") for allowed in ALLOWED_CHECKOUT_BASES) or rb == origin:
            return rb
    return origin


class ParseLogsRequest(BaseModel):
    log_text: str = Field(..., description="Raw multi-line server or application log text")
    redact_pii: bool = Field(default=False, description="Mask emails, phone numbers, and card numbers before parsing")


class ExtractEntitiesRequest(BaseModel):
    text: str = Field(..., description="Unstructured text, email, receipt, or invoice body")
    custom_pattern: str | None = Field(default=None, description="Optional safe regex pattern (<=200 chars)")
    redact_cards: bool = True


class CaptureOrderRequest(BaseModel):
    order_id: str


class ClaimUsdcRequest(BaseModel):
    tx_hash: str


def _landing_html() -> str:
    pay_to = os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")
    pp_btn = (
        '<button class="btn" style="background:#0ea5e9;color:#fff;" onclick="buyWithPayPal(\'starter\')">$3 Starter (30d · 45 Tools)</button>'
        f'<button class="btn paypal" id="buyBtn" onclick="buyWithPayPal(\'pro\')">Buy Instant API Key — ${get_pack_price_usd()} via PayPal</button>'
        '<button class="btn" style="background:#8b5cf6;color:#fff;" onclick="buyWithPayPal(\'agency\')">$29 Agency (5x RPM)</button>'
        if is_paypal_configured()
        else '<a class="btn sec" href="/pricing">Pricing &amp; RapidAPI (/pricing)</a>'
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>LogStruct Micro-API — Deterministic Log Parser &amp; Entity Extractor</title>
  <style>
    :root {{ --bg: #0b1020; --card: #131a2e; --border: #253052; --text: #e6ecf8; --muted: #93a3c7; --accent: #10b981; --pp: #0070ba; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }}
    .wrap {{ max-width: 980px; margin: 0 auto; padding: 36px 20px 64px; }}
    h1 {{ margin: 0 0 8px; font-size: 2rem; }}
    .sub {{ color: var(--muted); margin: 0 0 22px; max-width: 760px; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 24px; }}
    a.btn, button.btn {{ display: inline-block; background: var(--accent); color: #052e16; border: 0; text-decoration: none; padding: 10px 16px; border-radius: 8px; font-weight: 700; cursor: pointer; font-size: 0.95rem; }}
    a.btn.sec {{ background: var(--card); border: 1px solid var(--border); color: var(--text); font-weight: 600; }}
    button.btn.paypal {{ background: var(--pp); color: #fff; }}
    .banner {{ display: none; background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.4); color: #d1fae5; padding: 16px; border-radius: 10px; margin-bottom: 22px; }}
    .banner.err {{ background: rgba(239,68,68,0.14); border-color: rgba(239,68,68,0.4); color: #fecaca; }}
    .keybox {{ background: #090d1a; border: 1px solid var(--border); padding: 10px; border-radius: 6px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; word-break: break-all; margin-top: 8px; color: #fde68a; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
    @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }}
    textarea {{ width: 100%; min-height: 200px; background: #090d1a; color: #dbeafe; border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; }}
    pre {{ margin: 0; background: #090d1a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; max-height: 270px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; color: #d1fae5; }}
    code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #6ee7b7; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div style="background:linear-gradient(90deg,#064e3b,#1e1b4b);border:1px solid #10b981;border-radius:10px;padding:10px 14px;margin-bottom:18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;font-size:0.9rem;">
      <span><strong>One Key = All 45 Tools:</strong> Your LogStruct key also unlocks Agent Toolbox (20), Data Forge (20), CSV Doctor (2) &amp; Page2MD (1).</span>
      <a href="{STOREFRONT_URL}" style="color:#6ee7b7;font-weight:700;text-decoration:none;">Browse Full 45-Tool Storefront &rarr;</a>
    </div>
    <h1>LogStruct Micro-API</h1>
    <p class="sub">Deterministic sub-10ms API to parse Nginx/Apache/Syslog/JSONL logs with error-rate &amp; p95 latency summaries, or extract money amounts, invoice IDs, emails, URLs, and IPs from messy receipts &amp; emails.</p>
    <div class="actions">
      <a class="btn" href="/docs">OpenAPI Docs (/docs)</a>
      {pp_btn}
      <a class="btn sec" href="/health">Health (/health)</a>
    </div>
    <div id="payBanner" class="banner"></div>
    <div class="grid">
      <div class="card">
        <h2>1. Paste Logs or Invoice Text (Free Demo &le; 12 KB)</h2>
        <textarea id="inp">203.0.113.42 - - [25/Dec/2026:14:20:01 +0000] "POST /v1/pay HTTP/1.1" 502 182 "-" "curl/8.4" 412.5ms
2026-12-25T14:20:02Z ERROR [billing] Invoice INV-2026-881 failed for alice@acme.io ($149.50) latency=85ms
2026-12-25T14:20:05Z INFO [billing] Retried successfully order_id=ORD-9912 amount=149.50</textarea>
        <div style="display:flex; gap:8px; margin-top:12px;">
          <button class="btn" onclick="runDemo('logs')">Parse Logs</button>
          <button class="btn" style="background:#3b82f6;color:#fff;" onclick="runDemo('entities')">Extract Entities</button>
        </div>
      </div>
      <div class="card">
        <h2>2. Structured JSON Output</h2>
        <pre id="out">Click "Parse Logs" or "Extract Entities" to test live...</pre>
      </div>
    </div>
    <div class="card" style="margin-top:18px;">
      <h2>Instant Self-Serve Base Mainnet USDC Unlock (No Account Needed)</h2>
      <div style="color:#93a3c7; font-size:0.9rem; margin-bottom:10px;">
        Send <strong>1+ USDC</strong> (Starter, 30d), <strong>10+ USDC</strong> (Pro, 1 yr), or <strong>25+ USDC</strong> (Agency, 1 yr 5x RPM) on <strong>Base Mainnet</strong> to <code>{pay_to}</code>, then paste your tx hash for an immediate all-45-tools <code>X-API-Key</code> (or pay $0.01/call via x402):
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        <input id="usdcTx" type="text" placeholder="0x... Base Mainnet USDC tx hash" style="flex:1; min-width:260px; background:#090d1a; color:#e6ecf8; border:1px solid #253052; border-radius:8px; padding:10px 12px; font-family:ui-monospace,Consolas,monospace; font-size:13px;" />
        <button class="btn" id="claimBtn" onclick="claimUsdc()">Verify Tx &amp; Get API Key</button>
      </div>
    </div>
  </div>
  <script>
    async function runDemo(mode) {{
      const out = document.getElementById('out');
      const txt = document.getElementById('inp').value;
      const endpoint = mode === 'logs' ? '/v1/demo/parse-logs' : '/v1/demo/extract-entities';
      const body = mode === 'logs' ? {{ log_text: txt }} : {{ text: txt }};
      out.textContent = 'Running...';
      const res = await fetch(endpoint, {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify(body) }});
      out.textContent = JSON.stringify(await res.json(), null, 2);
    }}
    async function claimUsdc() {{
      const tx = document.getElementById('usdcTx').value.trim();
      if (!tx) return;
      const banner = document.getElementById('payBanner');
      const res = await fetch('/v1/billing/usdc/claim', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify({{ tx_hash: tx }}) }});
      const data = await res.json();
      banner.style.display = 'block';
      if (!res.ok) {{ banner.className = 'banner err'; banner.textContent = 'Error: ' + (data.detail || JSON.stringify(data)); return; }}
      banner.className = 'banner';
      banner.innerHTML = '<strong>Verified ' + data.amount_usdc + ' USDC!</strong> Save your <code>X-API-Key</code>:<div class="keybox">' + data.api_key + '</div>';
    }}
    async function buyWithPayPal(tier='pro') {{
      const res = await fetch('/v1/billing/paypal/create-order?tier=' + encodeURIComponent(tier), {{ method: 'POST' }});
      const data = await res.json();
      if (res.ok && data.approve_url) window.location.href = data.approve_url;
    }}
    (async function handlePayPalReturn() {{
      const params = new URLSearchParams(window.location.search);
      const orderId = params.get('token');
      if (params.get('paypal_return') === '1' && orderId) {{
        const banner = document.getElementById('payBanner');
        banner.style.display = 'block';
        banner.textContent = 'Finalizing PayPal payment and issuing your API key...';
        try {{
          const res = await fetch('/v1/billing/paypal/capture-order', {{
            method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify({{ order_id: orderId }})
          }});
          const data = await res.json();
          if (!res.ok) {{ banner.className = 'banner err'; banner.textContent = 'Capture error: ' + JSON.stringify(data); return; }}
          banner.className = 'banner';
          banner.innerHTML = '<strong>Payment confirmed ($' + data.amount_usd + ' USD)!</strong> Save your <code>X-API-Key</code>:<div class="keybox">' + data.api_key + '</div>';
          window.history.replaceState({{}}, document.title, '/');
        }} catch (e) {{
          banner.className = 'banner err'; banner.textContent = 'Capture error: ' + e;
        }}
      }}
    }})();
  </script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def landing() -> str:
    return _landing_html()


@app.get("/llms.txt", response_class=PlainTextResponse, include_in_schema=False)
def llms_txt(request: Request) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    pay_base = os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")
    pay_sol = os.getenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    return (
        f"# LogStruct Micro-API (v{app.version})\n\n"
        "> Deterministic sub-10ms server log parser (Nginx/Apache/Syslog/JSONL/key=value) and invoice/text entity extractor.\n\n"
        "## Paid Endpoints ($0.01 USDC/call via x402 v2 on Base & Solana Mainnet)\n"
        f"- POST {origin}/v1/parse-logs — Parse mixed server/app logs with error rates & p95 latency stats.\n"
        f"- POST {origin}/v1/extract-entities — Extract money amounts, invoice IDs, emails, URLs, IPs, dates & UUIDs.\n\n"
        "## Discovery & Payment\n"
        f"- Full 45-Tool Storefront & Unified Key Checkout: {STOREFRONT_URL}\n"
        f"- OpenAPI 3.1: {origin}/openapi.json\n"
        f"- x402 Discovery: {origin}/.well-known/x402\n"
        f"- Base Mainnet USDC payTo: {pay_base}\n"
        f"- Solana Mainnet USDC payTo: {pay_sol}\n"
        f"- Self-Serve Unified 45-Tool Pass: PayPal ($3 Starter / $10 Pro / $29 Agency) or Base USDC ($1 / $10 / $25) at {origin}/\n"
        f"- Remote Streamable HTTP MCP Endpoint: {origin}/mcp\n"
        "- Local stdio MCP Server (all 45 suite tools): npx -y github:csndrdre/agent-toolbox-mcp\n"
    )


@app.get("/health")
def health() -> dict[str, str | int | bool]:
    return {
        "status": "ok", "service": "logstruct-api", "version": app.version,
        "auth_mode": get_auth_mode(), "paypal_checkout_enabled": is_paypal_configured(),
        "max_text_bytes": int(os.getenv("MAX_TEXT_BYTES", str(MAX_TEXT_BYTES))),
    }


@app.get("/pricing")
def pricing() -> dict:
    return get_payment_info()


@app.get("/.well-known/x402", include_in_schema=False)
def x402_discovery(request: Request) -> dict:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    return {"version": 1, "resources": [f"{origin}/v1/parse-logs", f"{origin}/v1/extract-entities"]}


@app.get("/.well-known/x402.json")
def x402_manifest() -> dict:
    return {
        "service": "LogStruct Micro-API", "version": app.version,
        "endpoints": [
            {"method": "POST", "path": "/v1/parse-logs", "description": "Parse Nginx/Apache/Syslog/JSONL/app logs into structured JSON + error/p95 stats"},
            {"method": "POST", "path": "/v1/extract-entities", "description": "Extract money amounts, invoice IDs, emails, URLs, IPs, dates, UUIDs, and custom safe regex"},
        ],
        "payment": get_payment_info(),
    }


@app.post("/v1/billing/usdc/claim")
def usdc_claim(payload: ClaimUsdcRequest) -> dict:
    try:
        return verify_base_usdc_tx_and_issue_key(payload.tx_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Base RPC error: {exc}") from exc


@app.post("/v1/billing/paypal/create-order")
def pp_create(
    request: Request,
    tier: str = Query(default="pro"),
    return_base: str | None = Query(default=None),
) -> dict:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured yet.")
    base = _resolve_checkout_base(request, return_base)
    try:
        return create_paypal_order(f"{base}/?paypal_return=1", f"{base}/?paypal_cancel=1", tier=tier)
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"PayPal API error ({exc.code}).") from exc


@app.post("/v1/billing/paypal/capture-order")
def pp_capture(payload: CaptureOrderRequest) -> dict:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured yet.")
    try:
        return capture_paypal_order(payload.order_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/demo/parse-logs", include_in_schema=False)
def demo_parse_logs(payload: ParseLogsRequest, _caller: str = Depends(verify_demo_access)) -> dict:
    if len(payload.log_text.encode("utf-8")) > DEMO_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"Demo input limited to {DEMO_MAX_BYTES} bytes.")
    return parse_logs(payload.log_text, redact_pii=payload.redact_pii)


@app.post("/v1/demo/extract-entities", include_in_schema=False)
def demo_extract_entities(payload: ExtractEntitiesRequest, _caller: str = Depends(verify_demo_access)) -> dict:
    if len(payload.text.encode("utf-8")) > DEMO_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"Demo input limited to {DEMO_MAX_BYTES} bytes.")
    try:
        return extract_entities(payload.text, custom_pattern=payload.custom_pattern, redact_cards=payload.redact_cards)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


X402_RESPONSES = {402: {"description": "Payment Required — x402 v2 USDC offer on Base Mainnet & Solana Mainnet ($0.01/call)"}}


@app.post("/v1/parse-logs", openapi_extra=openapi_x_payment_info("0.01"), responses=X402_RESPONSES)
def parse_logs_endpoint(payload: ParseLogsRequest, _caller: str = Depends(verify_access)) -> dict:
    limit = int(os.getenv("MAX_TEXT_BYTES", str(MAX_TEXT_BYTES)))
    if len(payload.log_text.encode("utf-8")) > limit:
        raise HTTPException(status_code=413, detail=f"Payload exceeds {limit} bytes.")
    return parse_logs(payload.log_text, redact_pii=payload.redact_pii)


@app.post("/v1/extract-entities", openapi_extra=openapi_x_payment_info("0.01"), responses=X402_RESPONSES)
def extract_entities_endpoint(payload: ExtractEntitiesRequest, _caller: str = Depends(verify_access)) -> dict:
    limit = int(os.getenv("MAX_TEXT_BYTES", str(MAX_TEXT_BYTES)))
    if len(payload.text.encode("utf-8")) > limit:
        raise HTTPException(status_code=413, detail=f"Payload exceeds {limit} bytes.")
    try:
        return extract_entities(payload.text, custom_pattern=payload.custom_pattern, redact_cards=payload.redact_cards)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _mcp_demo_logstruct(a: dict) -> dict:
    mode = str(a.get("mode", "logs"))
    txt = str(a.get("text") or a.get("log_text") or "")
    if len(txt.encode("utf-8")) > DEMO_MAX_BYTES:
        raise ValueError(f"Demo input limited to {DEMO_MAX_BYTES} bytes.")
    if mode == "entities":
        return extract_entities(txt)
    return parse_logs(txt, redact_pii=bool(a.get("redact_pii", False)))


def _mcp_parse_logs(a: dict) -> dict:
    req = ParseLogsRequest(**a)
    limit = int(os.getenv("MAX_TEXT_BYTES", str(MAX_TEXT_BYTES)))
    if len(req.log_text.encode("utf-8")) > limit:
        raise ValueError(f"Payload exceeds {limit} bytes.")
    return parse_logs(req.log_text, redact_pii=req.redact_pii)


def _mcp_extract_entities(a: dict) -> dict:
    req = ExtractEntitiesRequest(**a)
    limit = int(os.getenv("MAX_TEXT_BYTES", str(MAX_TEXT_BYTES)))
    if len(req.text.encode("utf-8")) > limit:
        raise ValueError(f"Payload exceeds {limit} bytes.")
    return extract_entities(req.text, custom_pattern=req.custom_pattern, redact_cards=req.redact_cards)


mount_mcp_http(
    app,
    server_name="logstruct-api",
    server_version=app.version,
    price_label="$0.01",
    tools=[
        McpToolDef("list_payment_options", "List Payment & Unified Key Options", "Return $3/$10/$29 unified 45-tool checkout and x402 Base/Solana USDC pricing.", {"type": "object", "properties": {}}, lambda _a: get_payment_info(), x402_path=None),
        McpToolDef("demo_parse_or_extract", "Free Log & Entity Sandbox (<=12 KB)", "Parse server logs or extract money/invoice/email entities (<=12 KB) for free without an API key.", {"type": "object", "properties": {"mode": {"type": "string", "enum": ["logs", "entities"]}, "text": {"type": "string"}}, "required": ["text"]}, _mcp_demo_logstruct, x402_path=None),
        McpToolDef("log_parse", "Parse Mixed Server Logs + p95 Latency Stats", X402_ROUTES[("POST", "/v1/parse-logs")].description, X402_ROUTES[("POST", "/v1/parse-logs")].input_schema, _mcp_parse_logs, x402_path="/v1/parse-logs"),
        McpToolDef("extract_entities", "Extract Money, Invoices, Emails, IPs & Dates", X402_ROUTES[("POST", "/v1/extract-entities")].description, X402_ROUTES[("POST", "/v1/extract-entities")].input_schema, _mcp_extract_entities, x402_path="/v1/extract-entities"),
    ],
    x402_routes=X402_ROUTES,
    prompts=[
        McpPromptDef("triage_server_logs_and_invoices", "Parse raw server logs for 5xx spikes & p95 latency and extract invoice/money entities.", [{"name": "log_text", "description": "Raw server log text", "required": True}], lambda a: f"Call log_parse and extract_entities on these logs and summarize error rates, slow endpoints, and affected invoices:\n\n{a.get('log_text', '')}"),
    ],
    llms_builder=llms_txt,
)

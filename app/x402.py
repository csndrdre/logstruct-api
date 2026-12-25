"""
Official x402 v2 + Bazaar Discovery Middleware for LogStruct Micro-API (Zero External Deps).
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

BASE_NETWORK = "eip155:8453"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
SOLANA_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
DEFAULT_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww"
DEFAULT_FACILITATOR_URL = "https://facilitator.payai.network"
DEFAULT_PRICE_ATOMIC = "10000"  # $0.01 USDC

_fee_payer_cache: tuple[str, float] | None = None


@dataclass
class X402RouteSpec:
    method: str
    path: str
    description: str
    input_example: dict[str, Any]
    output_example: dict[str, Any]
    input_schema: dict[str, Any]
    price_atomic: str = DEFAULT_PRICE_ATOMIC
    max_timeout_seconds: int = 60


def get_facilitator_url() -> str:
    return os.getenv("X402_FACILITATOR_URL", DEFAULT_FACILITATOR_URL).strip().rstrip("/")


def get_solana_fee_payer() -> str:
    global _fee_payer_cache
    now = time.monotonic()
    if _fee_payer_cache and (now - _fee_payer_cache[1]) < 1800:
        return _fee_payer_cache[0]
    explicit = os.getenv("X402_SOLANA_FEE_PAYER", "").strip()
    if explicit:
        return explicit
    try:
        req = urllib.request.Request(f"{get_facilitator_url()}/supported", headers={"User-Agent": "x402-server/2.0", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
        for k in data.get("kinds") or []:
            if k.get("x402Version") == 2 and k.get("scheme") == "exact" and k.get("network") == SOLANA_NETWORK:
                fp = (k.get("extra") or {}).get("feePayer")
                if fp:
                    _fee_payer_cache = (str(fp), now)
                    return str(fp)
    except Exception:
        pass
    return DEFAULT_SOLANA_FEE_PAYER


def build_accepts(price_atomic: str, max_timeout: int = 60) -> list[dict[str, Any]]:
    accepts: list[dict[str, Any]] = []
    evm_addr = os.getenv("PAY_TO_BASE_ADDRESS", "").strip()
    sol_addr = os.getenv("PAY_TO_SOLANA_ADDRESS", "").strip()
    atomic = os.getenv("X402_PRICE_ATOMIC", price_atomic).strip() or price_atomic
    if evm_addr:
        accepts.append({
            "scheme": "exact", "network": BASE_NETWORK, "amount": atomic, "asset": BASE_USDC,
            "payTo": evm_addr, "maxTimeoutSeconds": max_timeout,
            "extra": {"name": "USD Coin", "version": "2", "assetTransferMethod": "eip3009"},
        })
    if sol_addr:
        accepts.append({
            "scheme": "exact", "network": SOLANA_NETWORK, "amount": atomic, "asset": SOLANA_USDC,
            "payTo": sol_addr, "maxTimeoutSeconds": max_timeout,
            "extra": {"feePayer": get_solana_fee_payer()},
        })
    return accepts


def build_payment_required_offer(request: Request, spec: X402RouteSpec) -> dict[str, Any]:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    return {
        "x402Version": 2,
        "error": "Payment Required — pay per call via x402 USDC (Base/Solana) or unlock ALL 45 tools ($3/$10/$29) at https://csndrdre.github.io/agent-toolbox-mcp/",
        "resource": {"url": f"{origin}{spec.path}", "description": spec.description, "mimeType": "application/json"},
        "accepts": build_accepts(spec.price_atomic, spec.max_timeout_seconds),
        "extensions": {
            "bazaar": {
                "info": {
                    "input": {"type": "http", "method": spec.method.upper(), "bodyType": "json", "body": spec.input_example},
                    "output": {"type": "json", "example": spec.output_example},
                },
                "schema": {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "input": {
                            "type": "object",
                            "properties": {
                                "type": {"type": "string", "const": "http"},
                                "method": {"type": "string", "const": spec.method.upper()},
                                "bodyType": {"type": "string", "const": "json"},
                                "body": spec.input_schema,
                            },
                            "required": ["type", "method", "bodyType", "body"],
                        }
                    },
                    "required": ["input"],
                },
            }
        },
    }


def _facilitator_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{get_facilitator_url()}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "x402-server/2.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_x402_header(header_val: str, accepts: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_b64 = header_val.strip()
    pad = "=" * ((4 - len(raw_b64) % 4) % 4)
    try:
        decoded = json.loads(base64.b64decode(raw_b64 + pad).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Malformed PAYMENT-SIGNATURE / X-PAYMENT header.") from exc
    if not isinstance(decoded, dict):
        raise ValueError("Payment payload must be JSON object.")
    version = int(decoded.get("x402Version") or 2)
    accepted_net = (decoded.get("accepted") or {}).get("network") or decoded.get("network")
    matched = next((a for a in accepts if a["network"] == accepted_net), None)
    if not matched:
        raise ValueError(f"Unsupported network: {accepted_net}")
    req_body = {"x402Version": version, "paymentPayload": decoded, "paymentRequirements": matched}
    ver = _facilitator_post("/verify", req_body)
    if not ver.get("isValid"):
        raise ValueError(f"Facilitator rejected payment: {ver.get('invalidReason', 'invalid')}")
    return ver, req_body


def settle_x402_payment(req_body: dict[str, Any]) -> dict[str, Any]:
    settle = _facilitator_post("/settle", req_body)
    if not settle.get("success"):
        raise ValueError(f"Facilitator settlement failed: {settle.get('errorReason', 'settlement_failed')}")
    return settle


def verify_and_settle_x402_header(header_val: str, accepts: list[dict[str, Any]]) -> dict[str, Any]:
    _, req_body = verify_x402_header(header_val, accepts)
    return settle_x402_payment(req_body)


def openapi_x_payment_info(price_usd: str = "0.01") -> dict[str, Any]:
    return {
        "x-payment-info": {
            "protocols": ["x402"], "pricingMode": "fixed", "price": price_usd,
            "currency": "USD", "networks": [BASE_NETWORK, SOLANA_NETWORK],
        }
    }


class X402PaymentMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, routes: dict[tuple[str, str], X402RouteSpec], has_alt_auth: Callable[[Request], bool]):
        super().__init__(app)
        self.routes = routes
        self.has_alt_auth = has_alt_auth

    async def dispatch(self, request: Request, call_next):
        spec = self.routes.get((request.method.upper(), request.url.path))
        if not spec:
            return await call_next(request)
        accepts = build_accepts(spec.price_atomic, spec.max_timeout_seconds)
        if not accepts or self.has_alt_auth(request):
            return await call_next(request)

        pay_hdr = request.headers.get("payment-signature") or request.headers.get("x-payment")
        if pay_hdr:
            try:
                ver, req_body = verify_x402_header(pay_hdr, accepts)
            except (ValueError, urllib.error.URLError, TimeoutError) as exc:
                offer = build_payment_required_offer(request, spec)
                offer["error"] = str(exc)
                encoded = base64.b64encode(json.dumps(offer, separators=(",", ":")).encode("utf-8")).decode("ascii")
                return JSONResponse(status_code=402, content=offer, headers={"PAYMENT-REQUIRED": encoded})
            request.state.x402_paid = True
            request.state.x402_payer = str(ver.get("payer") or "x402")
            response = await call_next(request)
            if 200 <= response.status_code < 300:
                try:
                    settlement = settle_x402_payment(req_body)
                except (ValueError, urllib.error.URLError, TimeoutError) as exc:
                    offer = build_payment_required_offer(request, spec)
                    offer["error"] = str(exc)
                    encoded = base64.b64encode(json.dumps(offer, separators=(",", ":")).encode("utf-8")).decode("ascii")
                    return JSONResponse(status_code=402, content=offer, headers={"PAYMENT-REQUIRED": encoded})
                response.headers["PAYMENT-RESPONSE"] = base64.b64encode(json.dumps(settlement, separators=(",", ":")).encode("utf-8")).decode("ascii")
            return response

        offer = build_payment_required_offer(request, spec)
        encoded = base64.b64encode(json.dumps(offer, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return JSONResponse(status_code=402, content=offer, headers={"PAYMENT-REQUIRED": encoded})

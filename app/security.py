"""Auth, HTTP 402 payment discovery, payload caps, and rate limiting for LogStruct Micro-API."""

from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque
from typing import Any
from fastapi import Header, HTTPException, Request

from app.billing import get_pack_price_usd, get_paypal_env, is_paypal_configured, verify_signed_api_key

MAX_TEXT_BYTES = int(os.getenv("MAX_TEXT_BYTES", str(2 * 1024 * 1024)))
DEMO_MAX_BYTES = 12 * 1024
RATE_LIMIT_RPM = int(os.getenv("RATE_LIMIT_RPM", "60"))
DEMO_RATE_LIMIT_RPM = int(os.getenv("DEMO_RATE_LIMIT_RPM", "10"))
BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

_buckets: dict[str, deque[float]] = defaultdict(deque)


def get_auth_mode() -> str:
    parts: list[str] = []
    if os.getenv("RAPIDAPI_PROXY_SECRET", "").strip():
        parts.append("rapidapi")
    if os.getenv("API_KEYS", "").strip():
        parts.append("apikey")
    if is_paypal_configured() or os.getenv("TOKEN_SIGNING_SECRET", "").strip():
        parts.append("signed")
    return "+".join(parts) if parts else "open-dev"


def get_payment_info() -> dict[str, Any]:
    pay_to_base = os.getenv("PAY_TO_BASE_ADDRESS", "").strip()
    pack_price = get_pack_price_usd()
    info: dict[str, Any] = {
        "pricing_model": "x402_per_call_or_unified_45_tool_pass_or_rapidapi",
        "unified_scope": "all_45_tools_across_5_services",
        "storefront_url": "https://csndrdre.github.io/agent-toolbox-mcp/",
        "x402_per_call_usd": "0.01",
        "paypal_checkout": {
            "enabled": is_paypal_configured(),
            "environment": get_paypal_env(),
            "pack_price_usd": pack_price,
            "create_order_endpoint": "/v1/billing/paypal/create-order?tier=starter|pro|agency",
            "tiers": {
                "starter": {"price_usd": "3.00", "valid_days": 30, "scope": "all_45_tools"},
                "pro": {"price_usd": pack_price, "valid_days": 365, "scope": "all_45_tools"},
                "agency": {"price_usd": "29.00", "valid_days": 365, "rpm_multiplier": 5, "scope": "all_45_tools"},
            },
        },
        "tiers": [
            {"name": "Starter Pass (PayPal)", "price_usd_one_time": 3.0, "valid_days": 30, "scope": "all_45_tools"},
            {"name": "Pro (Base USDC / PayPal)", "price_usd": float(pack_price), "valid_days": 365, "scope": "all_45_tools"},
            {"name": "Agency (PayPal / 25+ USDC, 5x RPM)", "price_usd": 29.0, "valid_days": 365, "scope": "all_45_tools"},
        ],
    }
    if pay_to_base:
        info["crypto_x402"] = {
            "scheme": "exact", "network": "base-mainnet", "chain_id": 8453, "asset": "USDC",
            "token_contract": BASE_USDC_CONTRACT, "decimals": 6, "pay_to": pay_to_base,
            "instant_claim_endpoint": "/v1/billing/usdc/claim",
            "starter_pack_usdc": "1.00 (30 days, all 45 tools)",
            "pro_pack_usdc": "10.00 (365 days, all 45 tools)",
            "agency_pack_usdc": "25.00 (365 days, 5x RPM, all 45 tools)",
        }
    return info


def reset_rate_limits() -> None:
    _buckets.clear()


def _enforce_rate_limit(key: str, rpm: int) -> None:
    if rpm <= 0:
        return
    now = time.monotonic()
    b = _buckets[key]
    while b and (now - b[0]) > 60.0:
        b.popleft()
    if len(b) >= rpm:
        raise HTTPException(status_code=429, detail=f"Rate limit exceeded ({rpm} req/min).")
    b.append(now)


def verify_demo_access(request: Request) -> str:
    host = request.client.host if request.client else "local"
    _enforce_rate_limit(f"demo:{host}", int(os.getenv("DEMO_RATE_LIMIT_RPM", str(DEMO_RATE_LIMIT_RPM))))
    return f"demo:{host}"


def extract_api_key(request: Request, x_api_key: str | None = None) -> str | None:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    hdr = request.headers.get("x-api-key")
    if hdr and hdr.strip():
        return hdr.strip()
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok:
            return tok
    return None


def has_valid_alt_auth(request: Request) -> bool:
    rapid_secret = os.getenv("RAPIDAPI_PROXY_SECRET", "").strip()
    valid_keys = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]
    signed_enabled = is_paypal_configured() or bool(os.getenv("TOKEN_SIGNING_SECRET", "").strip())
    hdr_rapid = request.headers.get("x-rapidapi-proxy-secret")
    hdr_key = extract_api_key(request)
    if rapid_secret and hdr_rapid and hmac.compare_digest(hdr_rapid, rapid_secret):
        return True
    if valid_keys and hdr_key and any(hmac.compare_digest(hdr_key, vk) for vk in valid_keys):
        return True
    if signed_enabled and hdr_key and verify_signed_api_key(hdr_key):
        return True
    return False


def verify_access(
    request: Request,
    x_api_key: str | None = Header(default=None),
    x_rapidapi_proxy_secret: str | None = Header(default=None),
    x_rapidapi_user: str | None = Header(default=None),
) -> str:
    if getattr(request.state, "x402_paid", False):
        caller_id = f"x402:{getattr(request.state, 'x402_payer', 'payer')}"
        _enforce_rate_limit(caller_id, int(os.getenv("RATE_LIMIT_RPM", str(RATE_LIMIT_RPM))))
        return caller_id

    key_val = extract_api_key(request, x_api_key)
    rapid_secret = os.getenv("RAPIDAPI_PROXY_SECRET", "").strip()
    valid_keys = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]
    signed_enabled = is_paypal_configured() or bool(os.getenv("TOKEN_SIGNING_SECRET", "").strip())

    caller_id: str | None = None
    rpm_mult = 1
    if rapid_secret or valid_keys or signed_enabled:
        authorized = False
        if rapid_secret and x_rapidapi_proxy_secret and hmac.compare_digest(x_rapidapi_proxy_secret, rapid_secret):
            authorized, caller_id = True, f"rapidapi:{x_rapidapi_user or 'anon'}"
        if not authorized and valid_keys and key_val:
            for vk in valid_keys:
                if hmac.compare_digest(key_val, vk):
                    authorized, caller_id = True, f"apikey:{vk[:8]}"
                    break
        if not authorized and signed_enabled and key_val:
            claims = verify_signed_api_key(key_val)
            if claims:
                authorized, caller_id = True, f"signed:{claims.get('ord', 'user')}"
                if claims.get("tier") in ("agency", "usdc_agency"):
                    rpm_mult = 5
        if not authorized:
            if os.getenv("PAY_TO_BASE_ADDRESS", "").strip() or is_paypal_configured():
                raise HTTPException(status_code=402, detail={"error": "Payment or API key required", "payment": get_payment_info()})
            raise HTTPException(status_code=401, detail="Unauthorized. Provide X-API-Key / Bearer token or route via RapidAPI.")
    else:
        caller_id = f"dev:{request.client.host if request.client else 'local'}"

    _enforce_rate_limit(caller_id, int(os.getenv("RATE_LIMIT_RPM", str(RATE_LIMIT_RPM))) * rpm_mult)
    return caller_id

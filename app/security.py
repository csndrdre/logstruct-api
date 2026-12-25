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
        "pricing_model": "usdc_instant_or_paypal_or_rapidapi",
        "paypal_checkout": {"enabled": is_paypal_configured(), "environment": get_paypal_env(), "pack_price_usd": pack_price},
        "tiers": [
            {"name": "Basic (Free)", "price_usd_month": 0, "requests_per_month": 100},
            {"name": "Starter (Base USDC)", "price_usdc_one_time": 1.0, "valid_days": 30},
            {"name": "Pro (Base USDC / PayPal / RapidAPI)", "price_usd": float(pack_price), "valid_days": 365},
        ],
    }
    if pay_to_base:
        info["crypto_x402"] = {
            "scheme": "exact", "network": "base-mainnet", "chain_id": 8453, "asset": "USDC",
            "token_contract": BASE_USDC_CONTRACT, "decimals": 6, "pay_to": pay_to_base,
            "instant_claim_endpoint": "/v1/billing/usdc/claim",
            "starter_pack_usdc": "1.00 (30 days)", "pro_pack_usdc": "10.00 (365 days)",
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


def has_valid_alt_auth(request: Request) -> bool:
    rapid_secret = os.getenv("RAPIDAPI_PROXY_SECRET", "").strip()
    valid_keys = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]
    signed_enabled = is_paypal_configured() or bool(os.getenv("TOKEN_SIGNING_SECRET", "").strip())
    hdr_rapid = request.headers.get("x-rapidapi-proxy-secret")
    hdr_key = request.headers.get("x-api-key")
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

    rapid_secret = os.getenv("RAPIDAPI_PROXY_SECRET", "").strip()
    valid_keys = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]
    signed_enabled = is_paypal_configured() or bool(os.getenv("TOKEN_SIGNING_SECRET", "").strip())

    caller_id: str | None = None
    if rapid_secret or valid_keys or signed_enabled:
        authorized = False
        if rapid_secret and x_rapidapi_proxy_secret and hmac.compare_digest(x_rapidapi_proxy_secret, rapid_secret):
            authorized, caller_id = True, f"rapidapi:{x_rapidapi_user or 'anon'}"
        if not authorized and valid_keys and x_api_key:
            for vk in valid_keys:
                if hmac.compare_digest(x_api_key, vk):
                    authorized, caller_id = True, f"apikey:{vk[:8]}"
                    break
        if not authorized and signed_enabled and x_api_key:
            claims = verify_signed_api_key(x_api_key)
            if claims:
                authorized, caller_id = True, f"signed:{claims.get('ord', 'user')}"
        if not authorized:
            if os.getenv("PAY_TO_BASE_ADDRESS", "").strip() or is_paypal_configured():
                raise HTTPException(status_code=402, detail={"error": "Payment or API key required", "payment": get_payment_info()})
            raise HTTPException(status_code=401, detail="Unauthorized. Provide X-API-Key or route via RapidAPI.")
    else:
        caller_id = f"dev:{request.client.host if request.client else 'local'}"

    _enforce_rate_limit(caller_id, int(os.getenv("RATE_LIMIT_RPM", str(RATE_LIMIT_RPM))))
    return caller_id

"""
PayPal Orders v2 + Autonomous On-Chain Base Mainnet Native USDC verification
and stateless HMAC-SHA256 API key provisioning (`lstr_v1.*`) for LogStruct Micro-API.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from typing import Any

KEY_PREFIX = "lstr_v1."
ACCEPTED_KEY_PREFIXES = ("suite_v1.", "atbx_v1.", "adfg_v1.", "csvdoc_v1.", "p2md_v1.", "lstr_v1.")
DEFAULT_PACK_PRICE_USD = "10.00"
DEFAULT_PACK_NAME = "All-45-Tools API Suite — Pro Pass (1 Year, LogStruct + 43 More Tools)"
DEFAULT_PACK_TTL_DAYS = 365
PAYPAL_TIERS: dict[str, tuple[str, int, str]] = {
    "starter": ("3.00", 30, "All-45-Tools API Suite — Starter Pass (30 Days, All 5 Services)"),
    "pro": ("10.00", 365, "All-45-Tools API Suite — Pro Pass (1 Year, All 5 Services)"),
    "agency": ("29.00", 365, "All-45-Tools API Suite — Agency Pass (1 Year, 5x Rate Limit, All 5 Services)"),
}

BASE_RPC_URL = os.getenv("BASE_RPC_URL", "https://mainnet.base.org")
BASE_USDC_CONTRACT = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
ERC20_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
MIN_USDC_STARTER = 1.0
MIN_USDC_PRO = 10.0
MIN_USDC_AGENCY = 25.0


def get_paypal_env() -> str:
    val = os.getenv("PAYPAL_ENVIRONMENT", "SANDBOX").strip().upper()
    return "PRODUCTION" if val in ("PRODUCTION", "LIVE") else "SANDBOX"


def get_paypal_api_base() -> str:
    return "https://api-m.paypal.com" if get_paypal_env() == "PRODUCTION" else "https://api-m.sandbox.paypal.com"


def is_paypal_configured() -> bool:
    return bool(os.getenv("PAYPAL_CLIENT_ID", "").strip() and os.getenv("PAYPAL_CLIENT_SECRET", "").strip())


def get_pack_price_usd() -> str:
    raw = os.getenv("PAYPAL_PACK_PRICE_USD", DEFAULT_PACK_PRICE_USD).strip()
    try:
        val = float(raw)
        return f"{val:.2f}" if val > 0 else DEFAULT_PACK_PRICE_USD
    except ValueError:
        return DEFAULT_PACK_PRICE_USD


def _get_signing_secret() -> bytes | None:
    explicit = os.getenv("TOKEN_SIGNING_SECRET", "").strip()
    if explicit:
        return explicit.encode("utf-8")
    pp_secret = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
    if pp_secret:
        return hashlib.sha256(f"logstruct-key-signing:{pp_secret}".encode("utf-8")).digest()
    return None


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def issue_signed_api_key(order_id: str, tier: str = "pro10k", ttl_days: int = DEFAULT_PACK_TTL_DAYS) -> str:
    secret = _get_signing_secret()
    if not secret:
        raise RuntimeError("TOKEN_SIGNING_SECRET or PAYPAL_CLIENT_SECRET must be configured.")
    now = int(time.time())
    payload = {"ord": order_id, "tier": tier, "iat": now, "exp": now + (ttl_days * 86400)}
    payload_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{KEY_PREFIX}{payload_b64}.{_b64u_encode(sig)}"


def verify_signed_api_key(token: str) -> dict[str, Any] | None:
    if not token:
        return None
    matched_prefix = next((p for p in ACCEPTED_KEY_PREFIXES if token.startswith(p)), None)
    if not matched_prefix:
        return None
    secret = _get_signing_secret()
    if not secret:
        return None
    body = token[len(matched_prefix) :]
    if "." not in body:
        return None
    payload_b64, sig_b64 = body.split(".", 1)
    expected_sig = _b64u_encode(hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def fetch_paypal_oauth_token() -> str:
    cid = os.getenv("PAYPAL_CLIENT_ID", "").strip()
    csec = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
    if not cid or not csec:
        raise RuntimeError("PayPal credentials are not configured.")
    creds = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        f"{get_paypal_api_base()}/v1/oauth2/token",
        data=b"grant_type=client_credentials",
        headers={"Authorization": f"Basic {creds}", "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return str(json.loads(resp.read().decode("utf-8"))["access_token"])


def create_paypal_order(return_url: str, cancel_url: str, tier: str = "pro") -> dict[str, Any]:
    tkey = (tier or "pro").strip().lower()
    if tkey not in PAYPAL_TIERS:
        tkey = "pro"
    tier_amt, ttl_days, desc = PAYPAL_TIERS[tkey]
    amt = get_pack_price_usd() if tkey == "pro" else tier_amt
    tok = fetch_paypal_oauth_token()
    body = {
        "intent": "CAPTURE",
        "purchase_units": [{"description": desc, "amount": {"currency_code": "USD", "value": amt}}],
        "payment_source": {"paypal": {"experience_context": {"brand_name": "LogStruct — 45-Tool API Suite", "user_action": "PAY_NOW", "return_url": return_url, "cancel_url": cancel_url}}},
    }
    req = urllib.request.Request(
        f"{get_paypal_api_base()}/v2/checkout/orders",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        order = json.loads(resp.read().decode("utf-8"))
    approve_url = next((l.get("href") for l in (order.get("links") or []) if l.get("rel") in ("payer-action", "approve")), None)
    return {"order_id": order.get("id"), "status": order.get("status"), "tier": tkey, "valid_days": ttl_days, "environment": get_paypal_env(), "amount_usd": amt, "approve_url": approve_url}


def capture_paypal_order(order_id: str) -> dict[str, Any]:
    clean_id = order_id.strip()
    if not clean_id or not all(c.isalnum() or c in "-_" for c in clean_id):
        raise ValueError("Invalid PayPal order_id format.")
    tok = fetch_paypal_oauth_token()
    req = urllib.request.Request(
        f"{get_paypal_api_base()}/v2/checkout/orders/{urllib.parse.quote(clean_id)}/capture",
        data=b"{}",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        result = json.loads(resp.read().decode("utf-8"))
    if result.get("status") != "COMPLETED":
        raise ValueError(f"PayPal order not completed (status={result.get('status')}).")
    captured_amount, captured_currency = 0.0, ""
    for pu in result.get("purchase_units") or []:
        for cap in ((pu.get("payments") or {}).get("captures")) or []:
            if cap.get("status") == "COMPLETED":
                amt = cap.get("amount") or {}
                captured_currency = str(amt.get("currency_code") or "")
                captured_amount += float(amt.get("value") or 0.0)
    if captured_currency != "USD" or captured_amount + 1e-6 < 3.0:
        raise ValueError(f"Captured payment verification failed: {captured_amount:.2f} {captured_currency}")
    if captured_amount + 1e-6 >= 29.0:
        tier, ttl = "agency", 365
    elif captured_amount + 1e-6 >= 10.0:
        tier, ttl = "pro10k", 365
    else:
        tier, ttl = "starter", 30
    return {
        "status": "COMPLETED", "environment": get_paypal_env(), "order_id": clean_id,
        "tier": tier, "valid_days": ttl, "scope": "all_45_tools_across_5_services",
        "amount_usd": f"{captured_amount:.2f}", "api_key": issue_signed_api_key(clean_id, tier=tier, ttl_days=ttl), "header_name": "X-API-Key",
    }


def verify_base_usdc_tx_and_issue_key(tx_hash: str) -> dict[str, Any]:
    pay_to = os.getenv("PAY_TO_BASE_ADDRESS", "").strip().lower()
    if not pay_to or not pay_to.startswith("0x") or len(pay_to) != 42:
        raise RuntimeError("PAY_TO_BASE_ADDRESS is not configured on this server.")
    h = tx_hash.strip().lower()
    if not h.startswith("0x") or len(h) != 66 or not all(c in "0123456789abcdef" for c in h[2:]):
        raise ValueError("Invalid Base transaction hash.")
    req = urllib.request.Request(
        os.getenv("BASE_RPC_URL", BASE_RPC_URL),
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [h]}).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "logstruct-usdc/0.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        receipt = json.loads(resp.read().decode("utf-8")).get("result")
    if not isinstance(receipt, dict):
        raise ValueError("Transaction receipt not found yet on Base Mainnet.")
    if str(receipt.get("status", "")).lower() != "0x1":
        raise ValueError("On-chain transaction failed or reverted.")
    expected_to = "0x" + pay_to.removeprefix("0x").rjust(64, "0")
    total_raw = 0
    for log in receipt.get("logs") or []:
        if str(log.get("address", "")).lower() != BASE_USDC_CONTRACT:
            continue
        topics = [str(t).lower() for t in (log.get("topics") or [])]
        if len(topics) >= 3 and topics[0] == ERC20_TRANSFER_TOPIC and topics[2] == expected_to:
            total_raw += int(str(log.get("data") or "0x0"), 16)
    usdc = round(total_raw / 1_000_000.0, 6)
    if usdc + 1e-6 < MIN_USDC_STARTER:
        raise ValueError(f"No qualifying Native USDC transfer to {pay_to} found in tx {h}.")
    if usdc + 1e-6 >= MIN_USDC_AGENCY:
        tier, ttl_days = "usdc_agency", 365
    elif usdc + 1e-6 >= MIN_USDC_PRO:
        tier, ttl_days = "usdc_pro", 365
    else:
        tier, ttl_days = "usdc_starter", 30
    return {
        "status": "VERIFIED", "network": "base-mainnet", "tx_hash": h, "amount_usdc": f"{usdc:.2f}",
        "tier": tier, "valid_days": ttl_days, "api_key": issue_signed_api_key(f"base:{h[:18]}", tier, ttl_days), "header_name": "X-API-Key",
    }

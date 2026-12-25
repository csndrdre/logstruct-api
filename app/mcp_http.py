"""
Zero-Dependency Hosted Streamable HTTP MCP Server (Protocol 2025-03-26 & 2024-11-05).

Exposes:
  - POST /mcp  (JSON-RPC 2.0: initialize, ping, tools/list, tools/call, resources/list, resources/read, prompts/list, prompts/get)
  - GET  /mcp  (Remote MCP discovery metadata)
  - DELETE /mcp (Session teardown -> 204)

Discovery (initialize, tools/list, resources/*, prompts/*) and free demo tools require ZERO auth.
Paid tools accept X-API-Key, Authorization: Bearer <key>, RapidAPI proxy secret, or x402 v2 PAYMENT-SIGNATURE
(verify -> execute -> settle only on success; failed calls are never charged).
"""

from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from typing import Any, Callable
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.security import get_payment_info, has_valid_alt_auth, verify_access, verify_demo_access
from app.x402 import (
    X402RouteSpec,
    build_accepts,
    build_payment_required_offer,
    settle_x402_payment,
    verify_x402_header,
)

SUPPORTED_PROTOCOLS = ("2025-03-26", "2024-11-05")


@dataclass
class McpToolDef:
    name: str
    title: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    x402_path: str | None = None  # None => free tool
    open_world: bool = False


@dataclass
class McpPromptDef:
    name: str
    description: str
    arguments: list[dict[str, Any]]
    builder: Callable[[dict[str, Any]], str]


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_to_mcp_dict(t: McpToolDef, price_label: str) -> dict[str, Any]:
    props = dict(t.input_schema.get("properties") or {})
    if t.x402_path:
        props["_x402_payment_signature"] = {
            "type": "string",
            "description": "Optional base64 x402 v2 PAYMENT-SIGNATURE payload for autonomous per-call USDC settlement.",
        }
    schema = {
        "type": "object",
        "properties": props,
        "required": list(t.input_schema.get("required") or []),
    }
    prefix = f"[Paid: {price_label} x402 or X-API-Key/Bearer] " if t.x402_path else "[Free] "
    return {
        "name": t.name,
        "description": f"{prefix}{t.description}",
        "inputSchema": schema,
        "annotations": {
            "title": t.title,
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": t.open_world,
        },
    }


def mount_mcp_http(
    app: FastAPI,
    *,
    server_name: str,
    server_version: str,
    price_label: str,
    tools: list[McpToolDef],
    x402_routes: dict[tuple[str, str], X402RouteSpec],
    prompts: list[McpPromptDef],
    llms_builder: Callable[[Request], str],
) -> None:
    tool_map: dict[str, McpToolDef] = {t.name: t for t in tools}
    prompt_map: dict[str, McpPromptDef] = {p.name: p for p in prompts}

    def _origin(request: Request) -> str:
        origin = str(request.base_url).rstrip("/")
        if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
            origin = "https://" + origin.removeprefix("http://")
        return origin

    def _handle_one(request: Request, msg: Any, extra_headers: dict[str, str]) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return _jsonrpc_err(None, -32600, "Invalid Request")
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        is_notif = req_id is None

        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or SUPPORTED_PROTOCOLS[0])
            proto = req_ver if req_ver in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            if is_notif:
                return None
            return _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {"name": server_name, "version": server_version},
                    "instructions": (
                        f"{server_name} v{server_version} remote Streamable HTTP MCP server. "
                        "Free tools (list_payment_options & demo_*) work immediately without credentials. "
                        "Paid tools accept Authorization: Bearer <key>, X-API-Key, or x402 v2 PAYMENT-SIGNATURE "
                        "(failed calls are never settled). One unified key ($3/$10/$29) unlocks all 45 suite tools at "
                        "https://csndrdre.github.io/agent-toolbox-mcp/."
                    ),
                },
            )

        if method in ("notifications/initialized", "notifications/cancelled"):
            return None

        if method == "ping":
            return None if is_notif else _jsonrpc_ok(req_id, {})

        if method == "tools/list":
            if is_notif:
                return None
            return _jsonrpc_ok(req_id, {"tools": [_tool_to_mcp_dict(t, price_label) for t in tools]})

        if method == "resources/list":
            if is_notif:
                return None
            return _jsonrpc_ok(
                req_id,
                {
                    "resources": [
                        {
                            "uri": f"mcp://{server_name}/catalog",
                            "name": f"{server_name} Tool Catalog",
                            "description": "Complete JSON catalog of tools, paths, and annotations for this service.",
                            "mimeType": "application/json",
                        },
                        {
                            "uri": f"mcp://{server_name}/pricing",
                            "name": f"{server_name} Pricing & Payment Rails",
                            "description": "Unified $3/$10/$29 All-45-Tools key checkout, Base/Solana x402 v2 rates, and USDC claim info.",
                            "mimeType": "application/json",
                        },
                        {
                            "uri": f"mcp://{server_name}/llms.txt",
                            "name": f"{server_name} llms.txt",
                            "description": "Machine-readable service documentation and discovery links.",
                            "mimeType": "text/plain",
                        },
                    ]
                },
            )

        if method == "resources/read":
            if is_notif:
                return None
            uri = str(params.get("uri") or "")
            if uri == f"mcp://{server_name}/catalog":
                body = json.dumps(
                    {
                        "server": server_name,
                        "version": server_version,
                        "origin": _origin(request),
                        "tools": [{"name": t.name, "title": t.title, "free": t.x402_path is None, "path": t.x402_path} for t in tools],
                    },
                    indent=2,
                )
                return _jsonrpc_ok(req_id, {"contents": [{"uri": uri, "mimeType": "application/json", "text": body}]})
            if uri == f"mcp://{server_name}/pricing":
                return _jsonrpc_ok(
                    req_id,
                    {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(get_payment_info(), indent=2)}]},
                )
            if uri == f"mcp://{server_name}/llms.txt":
                return _jsonrpc_ok(
                    req_id,
                    {"contents": [{"uri": uri, "mimeType": "text/plain", "text": llms_builder(request)}]},
                )
            return _jsonrpc_err(req_id, -32602, f"Unknown resource URI: {uri}")

        if method == "prompts/list":
            if is_notif:
                return None
            return _jsonrpc_ok(
                req_id,
                {
                    "prompts": [
                        {"name": p.name, "description": p.description, "arguments": p.arguments}
                        for p in prompts
                    ]
                },
            )

        if method == "prompts/get":
            if is_notif:
                return None
            pname = str(params.get("name") or "")
            pdef = prompt_map.get(pname)
            if not pdef:
                return _jsonrpc_err(req_id, -32602, f"Unknown prompt: {pname}")
            pargs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            return _jsonrpc_ok(
                req_id,
                {
                    "description": pdef.description,
                    "messages": [{"role": "user", "content": {"type": "text", "text": pdef.builder(pargs)}}],
                },
            )

        if method == "tools/call":
            if is_notif:
                return None
            tname = str(params.get("name") or "")
            targs = dict(params.get("arguments") or {}) if isinstance(params.get("arguments"), dict) else {}
            tdef = tool_map.get(tname)
            if not tdef:
                return _jsonrpc_ok(
                    req_id,
                    {"isError": True, "content": [{"type": "text", "text": f"Unknown tool '{tname}'. Call tools/list first."}]},
                )

            # Free tool (no payment required)
            if tdef.x402_path is None:
                try:
                    verify_demo_access(request)
                    res = tdef.handler(targs)
                    return _jsonrpc_ok(
                        req_id,
                        {
                            "content": [{"type": "text", "text": json.dumps(res, indent=2, default=str)}],
                            "structuredContent": res,
                        },
                    )
                except HTTPException as exc:
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": str(exc.detail)}]})
                except Exception as exc:
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": f"Error: {exc}"}]})

            # Paid tool: check alt auth (X-API-Key / Bearer / RapidAPI) or x402 PAYMENT-SIGNATURE
            x402_sig = str(targs.pop("_x402_payment_signature", "") or "").strip() or (
                request.headers.get("payment-signature") or request.headers.get("x-payment") or ""
            ).strip()
            spec = x402_routes.get(("POST", tdef.x402_path))
            accepts = build_accepts(spec.price_atomic, spec.max_timeout_seconds) if spec else []

            settlement_req: dict[str, Any] | None = None
            if has_valid_alt_auth(request):
                try:
                    verify_access(
                        request,
                        x_api_key=request.headers.get("x-api-key"),
                        x_rapidapi_proxy_secret=request.headers.get("x-rapidapi-proxy-secret"),
                        x_rapidapi_user=request.headers.get("x-rapidapi-user"),
                    )
                except HTTPException as exc:
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": str(exc.detail)}]})
            elif accepts:
                if not x402_sig:
                    offer = build_payment_required_offer(request, spec)  # type: ignore[arg-type]
                    encoded = base64.b64encode(json.dumps(offer, separators=(",", ":")).encode("utf-8")).decode("ascii")
                    extra_headers["PAYMENT-REQUIRED"] = encoded
                    msg_obj = {
                        "status": 402,
                        "message": (
                            f"Payment Required ({price_label} x402 USDC on Base/Solana, or pass Authorization: Bearer <key> / X-API-Key). "
                            "Get one unified key for all 45 tools ($3/$10/$29) at https://csndrdre.github.io/agent-toolbox-mcp/, "
                            "or try the free demo_* tools on this MCP server without a key."
                        ),
                        "payment_required_header": encoded,
                        "x402_offer": offer,
                    }
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": json.dumps(msg_obj, indent=2)}]})
                try:
                    ver, settlement_req = verify_x402_header(x402_sig, accepts)
                    request.state.x402_paid = True
                    request.state.x402_payer = str(ver.get("payer") or "x402")
                    verify_access(request)
                except Exception as exc:
                    offer = build_payment_required_offer(request, spec)  # type: ignore[arg-type]
                    offer["error"] = str(exc)
                    encoded = base64.b64encode(json.dumps(offer, separators=(",", ":")).encode("utf-8")).decode("ascii")
                    extra_headers["PAYMENT-REQUIRED"] = encoded
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": json.dumps(offer, indent=2)}]})
            else:
                try:
                    verify_access(request)
                except HTTPException as exc:
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": str(exc.detail)}]})

            # Execute tool BEFORE settling x402 (failed calls are NEVER charged!)
            try:
                res = tdef.handler(targs)
            except HTTPException as exc:
                return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": str(exc.detail)}]})
            except Exception as exc:
                return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": f"Tool error: {exc}"}]})

            if settlement_req is not None:
                try:
                    settlement = settle_x402_payment(settlement_req)
                    extra_headers["PAYMENT-RESPONSE"] = base64.b64encode(
                        json.dumps(settlement, separators=(",", ":")).encode("utf-8")
                    ).decode("ascii")
                except Exception as exc:
                    return _jsonrpc_ok(req_id, {"isError": True, "content": [{"type": "text", "text": f"Settlement failed: {exc}"}]})

            return _jsonrpc_ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2, default=str)}],
                    "structuredContent": res,
                },
            )

        return None if is_notif else _jsonrpc_err(req_id, -32601, f"Method not found: {method}")

    @app.get("/mcp", include_in_schema=False)
    def mcp_info(request: Request) -> dict[str, Any]:
        return {
            "protocol": "mcp",
            "transport": "streamable-http",
            "protocolVersions": list(SUPPORTED_PROTOCOLS),
            "endpoint": f"{_origin(request)}/mcp",
            "serverInfo": {"name": server_name, "version": server_version},
            "toolCount": len(tools),
            "freeTools": [t.name for t in tools if t.x402_path is None],
            "authModes": ["none (discovery & free demo tools)", "Authorization: Bearer <unified-key>", "X-API-Key", "x402 v2 PAYMENT-SIGNATURE"],
            "storefrontUrl": "https://csndrdre.github.io/agent-toolbox-mcp/",
        }

    @app.delete("/mcp", include_in_schema=False)
    def mcp_delete() -> Response:
        return Response(status_code=204)

    @app.post("/mcp", include_in_schema=False)
    async def mcp_rpc(request: Request) -> Response:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content=_jsonrpc_err(None, -32700, "Parse error"))

        session_id = request.headers.get("mcp-session-id") or str(uuid.uuid4())
        extra_headers: dict[str, str] = {"Mcp-Session-Id": session_id}

        if isinstance(body, list):
            responses = [r for r in (_handle_one(request, item, extra_headers) for item in body) if r is not None]
            if not responses:
                return Response(status_code=202, headers=extra_headers)
            return JSONResponse(content=responses, headers=extra_headers)

        res = _handle_one(request, body, extra_headers)
        if res is None:
            return Response(status_code=202, headers=extra_headers)
        return JSONResponse(content=res, headers=extra_headers)

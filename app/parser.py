"""
Deterministic server-log parser (Nginx/Apache Common+Combined, Syslog, JSONL, key=value)
and structured business entity extractor (amounts, dates, invoice IDs, emails, URLs, IPs,
UUIDs, semver, phones) with zero external dependencies and ReDoS-safe patterns.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

# Combined/Common Nginx & Apache access log
ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/(?P<http_ver>[\d.]+))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    r'(?:.*?(?P<latency_ms>\d+(?:\.\d+)?)\s*ms)?'
)

# Standard app log: "2026-12-25T14:20:01Z ERROR [auth] Failed login user=bob latency=12.4ms"
APP_LOG_RE = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+'
    r'(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b\s*'
    r'(?:\[(?P<component>[^\]]+)\]\s*)?(?P<message>.*)$',
    re.IGNORECASE,
)

# Syslog: "Dec 25 14:20:01 web-01 nginx[1234]: upstream timed out"
SYSLOG_RE = re.compile(
    r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+(?P<process>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$'
)

KV_PAIR_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_.-]{0,40})=(?:"([^"]*)"|([^\s,]+))')

# Entity extractors
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
URL_RE = re.compile(r"\bhttps?://[^\s<>\"')\]}]+")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
DATE_RE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b")
MONEY_RE = re.compile(
    r"(?:(?P<sym>[\$€£¥])\s*(?P<val1>\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?))"
    r"|(?:(?P<val2>\d{1,3}(?:\.\d{3})+,\d{2}|\d+,\d{2})\s*(?P<sym2>€|EUR|USD|GBP))"
    r"|(?:(?P<val3>\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?)\s*(?P<code3>USD|EUR|GBP|USDC)\b)"
)
INVOICE_RE = re.compile(r"\b(?:INV|INVOICE|ORDER|ORD|PO|RECEIPT)[#:\-\s]{1,3}([A-Z0-9][A-Z0-9\-]{2,24})\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)")
SEMVER_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _extract_kv(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for m in KV_PAIR_RE.finditer(text):
        k = m.group(1)
        v_raw = m.group(2) if m.group(2) is not None else m.group(3)
        if v_raw is None:
            continue
        if re.fullmatch(r"-?\d+", v_raw):
            out[k] = int(v_raw)
        elif re.fullmatch(r"-?\d+\.\d+", v_raw):
            out[k] = float(v_raw)
        else:
            out[k] = v_raw
    return out


def parse_logs(log_text: str, redact_pii: bool = False) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    formats = Counter()
    levels = Counter()
    statuses = Counter()
    ips = Counter()
    latencies: list[float] = []

    for idx, raw_line in enumerate(log_text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if redact_pii:
            line = EMAIL_RE.sub("[REDACTED_EMAIL]", line)
            line = PHONE_RE.sub("[REDACTED_PHONE]", line)
            line = CARD_RE.sub(lambda m: "[REDACTED_CARD]" if 13 <= len(re.sub(r"\D", "", m.group(0))) <= 19 else m.group(0), line)

        rec: dict[str, Any] = {"line": idx}
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    formats["jsonl"] += 1
                    lvl = str(obj.get("level") or obj.get("severity") or "INFO").upper()
                    levels[lvl] += 1
                    rec.update({"format": "jsonl", "level": lvl, "data": obj})
                    if "status" in obj and str(obj["status"]).isdigit():
                        statuses[int(obj["status"])] += 1
                    if "latency_ms" in obj:
                        try:
                            latencies.append(float(obj["latency_ms"]))
                        except (ValueError, TypeError):
                            pass
                    entries.append(rec)
                    continue
            except json.JSONDecodeError:
                pass

        m_acc = ACCESS_LOG_RE.match(line)
        if m_acc:
            formats["access_log"] += 1
            gd = m_acc.groupdict()
            st = int(gd["status"])
            statuses[st] += 1
            lvl = "ERROR" if st >= 500 else ("WARN" if st >= 400 else "INFO")
            levels[lvl] += 1
            ips[gd["ip"]] += 1
            entry = {
                "line": idx,
                "format": "access_log",
                "level": lvl,
                "ip": gd["ip"],
                "timestamp": gd["timestamp"],
                "method": gd["method"],
                "path": gd["path"],
                "status": st,
                "bytes": int(gd["bytes"]) if gd["bytes"].isdigit() else 0,
            }
            if gd.get("latency_ms"):
                lat = float(gd["latency_ms"])
                entry["latency_ms"] = lat
                latencies.append(lat)
            entries.append(entry)
            continue

        m_app = APP_LOG_RE.match(line)
        if m_app:
            formats["app_log"] += 1
            gd = m_app.groupdict()
            lvl = gd["level"].upper()
            if lvl == "WARNING":
                lvl = "WARN"
            levels[lvl] += 1
            kv = _extract_kv(gd["message"])
            entry = {
                "line": idx,
                "format": "app_log",
                "timestamp": gd["timestamp"],
                "level": lvl,
                "component": gd.get("component"),
                "message": gd["message"],
            }
            if kv:
                entry["fields"] = kv
            entries.append(entry)
            continue

        m_sys = SYSLOG_RE.match(line)
        if m_sys:
            formats["syslog"] += 1
            gd = m_sys.groupdict()
            msg = gd["message"]
            lvl = "ERROR" if any(w in msg.lower() for w in ("error", "fail", "timeout", "panic", "refused")) else "INFO"
            levels[lvl] += 1
            entries.append({
                "line": idx,
                "format": "syslog",
                "timestamp": gd["timestamp"],
                "host": gd["host"],
                "process": gd["process"],
                "pid": int(gd["pid"]) if gd.get("pid") else None,
                "level": lvl,
                "message": msg,
            })
            continue

        kv = _extract_kv(line)
        if len(kv) >= 2:
            formats["key_value"] += 1
            lvl = str(kv.get("level") or kv.get("lvl") or "INFO").upper()
            levels[lvl] += 1
            entries.append({"line": idx, "format": "key_value", "level": lvl, "fields": kv})
        else:
            formats["unstructured"] += 1
            lvl = "ERROR" if any(w in line.lower() for w in ("error", "exception", "traceback", "failed")) else "INFO"
            levels[lvl] += 1
            entries.append({"line": idx, "format": "unstructured", "level": lvl, "message": line})

    total = len(entries)
    err_cnt = levels["ERROR"] + levels["FATAL"] + levels["CRITICAL"]
    summary: dict[str, Any] = {
        "total_lines_parsed": total,
        "formats_detected": dict(formats),
        "level_counts": dict(levels),
        "error_rate_percent": round((err_cnt / total) * 100.0, 2) if total else 0.0,
        "status_code_counts": dict(statuses),
        "top_ips": [{"ip": ip, "count": c} for ip, c in ips.most_common(5)],
    }
    if latencies:
        lat_sorted = sorted(latencies)
        p95_idx = min(len(lat_sorted) - 1, int(round(0.95 * (len(lat_sorted) - 1))))
        summary["latency_ms"] = {
            "avg": round(sum(lat_sorted) / len(lat_sorted), 2),
            "p95": round(lat_sorted[p95_idx], 2),
            "max": round(lat_sorted[-1], 2),
        }

    return {"summary": summary, "entries": entries}


def extract_entities(text: str, custom_pattern: str | None = None, redact_cards: bool = True) -> dict[str, Any]:
    def _uniq(seq: list[str]) -> list[str]:
        return list(dict.fromkeys(seq))

    amounts: list[dict[str, Any]] = []
    sym_map = {"$": "USD", "€": "EUR", "£": "GBP", "¥": "JPY"}
    for m in MONEY_RE.finditer(text):
        gd = m.groupdict()
        if gd["val1"]:
            amounts.append({"raw": m.group(0), "currency": sym_map.get(gd["sym"], gd["sym"]), "value": float(gd["val1"].replace(",", ""))})
        elif gd["val2"]:
            amounts.append({"raw": m.group(0), "currency": sym_map.get(gd["sym2"], gd["sym2"]), "value": float(gd["val2"].replace(".", "").replace(",", "."))})
        elif gd["val3"]:
            amounts.append({"raw": m.group(0), "currency": gd["code3"], "value": float(gd["val3"].replace(",", ""))})

    card_hits = []
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19:
            card_hits.append(f"****-****-****-{digits[-4:]}" if redact_cards else m.group(0))

    entities: dict[str, Any] = {
        "emails": _uniq(EMAIL_RE.findall(text)),
        "urls": _uniq(URL_RE.findall(text)),
        "ipv4_addresses": _uniq(IPV4_RE.findall(text)),
        "dates": _uniq(DATE_RE.findall(text)),
        "money_amounts": amounts,
        "invoice_or_order_ids": _uniq(INVOICE_RE.findall(text)),
        "phone_numbers": _uniq(PHONE_RE.findall(text)),
        "uuids": _uniq(UUID_RE.findall(text)),
        "semver_versions": _uniq(SEMVER_RE.findall(text)),
        "payment_cards_masked": _uniq(card_hits),
    }

    if custom_pattern:
        if len(custom_pattern) > 200:
            raise ValueError("custom_pattern exceeds 200-character safety limit.")
        # Reject classic catastrophic backtracking nested quantifiers
        if re.search(r"\([^)]*[+*][^)]*\)[+*?{]", custom_pattern):
            raise ValueError("Rejected potentially unsafe nested-quantifier regex pattern.")
        try:
            compiled = re.compile(custom_pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regex syntax: {exc}") from exc
        matches = [m.group(0) for m in compiled.finditer(text[:100_000])][:200]
        entities["custom_matches"] = matches

    counts = {k: len(v) for k, v in entities.items()}
    return {"counts": counts, "entities": entities}

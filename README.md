# LogStruct Micro-API

Deterministic FastAPI micro-API for parsing mixed server logs (Nginx/Apache, Syslog, JSONL, key=value, app logs) with error-rate & p95 latency analytics and extracting structured entities (money amounts, invoice IDs, emails, URLs, IPs, dates, UUIDs, safe custom regex) from messy text—zero LLM token cost.

- `GET /` — Interactive live playground + self-serve Base Mainnet USDC instant API key claim
- `POST /v1/parse-logs` — Structured log parser + analytics
- `POST /v1/extract-entities` — Invoice/receipt/text entity extractor (ReDoS-protected)
- `POST /v1/billing/usdc/claim` — Autonomous on-chain Base Mainnet USDC verification ($1 Starter / $10 Pro)
- `GET /.well-known/x402.json` — Machine-readable payment discovery

## License
MIT

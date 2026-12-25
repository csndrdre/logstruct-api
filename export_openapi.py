#!/usr/bin/env python3
import json
from pathlib import Path
from app.main import app
out = Path(__file__).resolve().parent / "openapi.json"
out.write_text(json.dumps(app.openapi(), indent=2) + "\n", encoding="utf-8")
print(f"Exported OpenAPI schema -> {out}")

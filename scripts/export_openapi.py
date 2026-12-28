"""Export the real OpenAPI 3.1 document from the UDAS FastAPI app factory.

Does NOT enable public `/openapi.json` on the runtime server (`openapi_url=None`).
Usage:
    PYTHONPATH=src .venv/bin/python scripts/export_openapi.py
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import SecretStr

from udas.api.app import create_app
from udas.runtime.config import RuntimeConfig


def main() -> None:
    cfg = RuntimeConfig(
        database_url=SecretStr("postgresql://<user>:<password>@<host>:<port>/<db>"),
        environment="test",
    )
    app = create_app(cfg)
    schema = app.openapi()
    out_path = Path("docs/frontend/openapi.m1.5-p4b.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(schema.get('paths', {}))} paths)")


if __name__ == "__main__":
    main()

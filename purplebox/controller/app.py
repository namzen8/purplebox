"""The controller's HTTP app. v1 skeleton: only GET /health on 127.0.0.1:7777 (M1.11).

The controller is the one container with internet access, and it never sends attack traffic. Later
milestones add the match API, SSE and the static dashboard under /api, all behind the dashboard
token (safety rule 9); /health and the static files stay open. For now it answers a health check.
"""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI


def build() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


def main() -> None:
    uvicorn.run(build(), host="0.0.0.0", port=7777, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()

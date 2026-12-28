"""The controller's HTTP app. v1 skeleton: only GET /health on 127.0.0.1:7777 (M1.11).

The controller is the one container with internet access, and it never sends attack traffic. Later
milestones add the match API, SSE and the static dashboard under /api, all behind the dashboard
token (safety rule 9); /health and the static files stay open. For now it answers a health check.
"""

from __future__ import annotations

import os
from pathlib import Path

import uvicorn
from fastapi import FastAPI


def build(token: str | None = None) -> FastAPI:
    token = token or os.environ.get("PURPLEBOX_TOKEN")
    if not token:  # the dashboard token guards every /api route; without it there is nothing safe to serve
        raise RuntimeError("PURPLEBOX_TOKEN is not set; the controller refuses to start without it (safety rule 9)")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    from purplebox.controller.api import add_match_api

    add_match_api(app, token, Path("runs"))

    from purplebox.controller.static import mount_dashboard

    mount_dashboard(app)  # serve the built dashboard at /, after /health and /api so it shadows neither
    return app


def main() -> None:
    uvicorn.run(build(), host="0.0.0.0", port=7777, access_log=False, log_level="warning")  # build() needs the token


if __name__ == "__main__":
    main()

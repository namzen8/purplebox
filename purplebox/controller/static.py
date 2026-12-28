"""Serve the built Vue dashboard (M9.1). The controller serves the built files at /, so /health and the
static files stay open while every /api route is behind the dashboard token (safety rule 9). The mount
is added last, after /health and /api, so the static catch-all never shadows them."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles


def dashboard_dir() -> Path:
    """Where the built dashboard lives: PURPLEBOX_DASHBOARD_DIR in the image, else the repo build output."""
    override = os.environ.get("PURPLEBOX_DASHBOARD_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / "dashboard" / "dist"


def mount_dashboard(app: FastAPI, build_dir: Path | None = None) -> bool:
    """Mount the built dashboard at / if it has been built; return whether it was mounted."""
    build_dir = build_dir or dashboard_dir()
    if not (build_dir / "index.html").exists():  # no build present (e.g. a dev run before the build)
        return False
    app.mount("/", StaticFiles(directory=str(build_dir), html=True), name="dashboard")
    return True

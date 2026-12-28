"""The controller serves the built dashboard at / (M9.1), and skips it cleanly when not built."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from starlette.testclient import TestClient

from purplebox.controller.static import mount_dashboard


def test_mount_is_skipped_when_there_is_no_build(tmp_path: Path) -> None:
    assert mount_dashboard(FastAPI(), tmp_path) is False  # no index.html -> nothing mounted


def test_mount_serves_the_index_at_root_when_built(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<!doctype html><title>purplebox</title>")
    app = FastAPI()
    assert mount_dashboard(app, tmp_path) is True
    body = TestClient(app).get("/").text
    assert "<title>purplebox</title>" in body

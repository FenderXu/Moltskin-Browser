"""Real Chromium 159 end-to-end verification for Hubstudio compat bridge & UI/API tab snapshot routing."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
from threading import Thread
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from moltskin.services.core import (
    cdp,
    chromium,
    hubstudio_compat,
    launcher,
    main,
    security,
    tab_snapshots,
)


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _installed_kernel_binary() -> Path | None:
    repo_kernels = Path(__file__).resolve().parents[1] / "data" / "kernels"
    if repo_kernels.is_dir():
        for cand in sorted(repo_kernels.glob("*/Moltskin Browser.app/Contents/MacOS/Chromium"), reverse=True):
            if cand.is_file():
                return cand
    try:
        binary, _, _ = chromium.resolve_build("")
        p = Path(binary)
        return p if p.is_file() else None
    except Exception:
        return None


def _has_installed_kernel() -> bool:
    return _installed_kernel_binary() is not None


class _FixturePageHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):  # noqa: N802
        body = f"<html><head><title>Fixture {self.path}</title></head><body><h1>{self.path}</h1></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def local_page_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FixturePageHandler)
    port = int(srv.server_address[1])
    thr = Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.skipif(not _has_installed_kernel(), reason="Prebuilt Chromium 159 kernel not installed")
def test_real_chromium_hubstudio_bridge_and_tab_snapshot_e2e(
    data_dir,
    disposable_chromium_keychain,
    local_page_server,
    monkeypatch,
):
    """Launch real Moltskin Chromium 159 headless instances through both Hubstudio bridge and UI mode."""
    real_bin = _installed_kernel_binary()
    assert real_bin is not None
    monkeypatch.setenv("MOLTSKIN_CHROMIUM_BIN", str(real_bin))
    monkeypatch.setenv("MOLTSKIN_CHROMIUM_BINARY", str(real_bin))
    repo_kernels = Path(__file__).resolve().parents[1] / "data" / "kernels"
    if repo_kernels.is_dir() and not (data_dir / "kernels").exists():
        (data_dir / "kernels").symlink_to(repo_kernels)
    with TestClient(main.app, headers={"Authorization": f"Bearer {security.get_token()}"}) as api:
        bridge_port = _free_loopback_port()
        try:
            # Enable Hubstudio loopback bridge
            api.put(
                "/api/v1/compat/hubstudio/config",
                json={"enabled": True, "port": bridge_port},
            ).raise_for_status()

            # 1. Create & launch a real headless Chromium 159 via Hubstudio Local API bridge
            with httpx.Client(trust_env=False, timeout=20.0) as hc:
                env_res = hc.post(
                    f"http://127.0.0.1:{bridge_port}/api/v1/env/create",
                    json={"containerName": "Real-HS-E2E"},
                ).raise_for_status().json()
                assert env_res["code"] == 0
                code = env_res["data"]["containerCode"]
                pid = env_res["data"]["containerId"]

                start_res = hc.post(
                    f"http://127.0.0.1:{bridge_port}/api/v1/browser/start",
                    json={"containerCode": code, "isHeadless": True},
                ).raise_for_status().json()
                assert start_res["code"] == 0, start_res
                ws_url = start_res["data"]["ws"]["puppeteer"]
                debug_port = start_res["data"]["debuggingPort"]
                assert ws_url.startswith("ws://127.0.0.1:")
                assert isinstance(debug_port, int) and debug_port > 0

                # Verify live status reflects active real Chromium process
                status_res = hc.get(
                    f"http://127.0.0.1:{bridge_port}/api/v1/browser/all-browser-status"
                ).raise_for_status().json()
                assert status_res["code"] == 0
                assert any(c["containerCode"] == code and c["debuggingPort"] == debug_port for c in status_res["data"]["containers"])

                # Stop via Hubstudio bridge
                stop_res = hc.post(
                    f"http://127.0.0.1:{bridge_port}/api/v1/browser/stop",
                    json={"containerCode": code},
                ).raise_for_status().json()
                assert stop_res["code"] == 0

            # 2. UI mode launch -> open two real HTTP pages -> UI stop freezes snapshot
            prof_row = api.get(f"/api/v1/profiles/{pid}").raise_for_status().json()["data"]
            pdir = Path(prof_row["user_data_dir"])
            url_a = f"{local_page_server}/page-a"
            url_b = f"{local_page_server}/page-b"

            ui_sess1 = launcher.launch(pid, actor="local", temporary_headless=True, launch_mode="ui")
            assert ui_sess1["launch_mode"] == "ui"
            cdp.new_page(pdir, url_a)
            cdp.new_page(pdir, url_b)
            time.sleep(0.4)

            launcher.stop(ui_sess1["session_id"], actor="local")
            snap = tab_snapshots.read_snapshot(pdir)
            assert snap is not None
            assert snap["frozen"] is True
            assert url_a in snap["urls"]
            assert url_b in snap["urls"]

            # 3. API mode launch via Hubstudio bridge MUST NOT inherit UI frozen tabs
            with httpx.Client(trust_env=False, timeout=20.0) as hc:
                start_api2 = hc.post(
                    f"http://127.0.0.1:{bridge_port}/api/v1/browser/start",
                    json={"containerCode": code, "isHeadless": True},
                ).raise_for_status().json()
                assert start_api2["code"] == 0
                time.sleep(0.3)
                api_pages = [p.get("url") for p in cdp.list_pages(pdir, timeout=5.0)]
                assert url_a not in api_pages
                assert url_b not in api_pages

                hc.post(
                    f"http://127.0.0.1:{bridge_port}/api/v1/browser/stop",
                    json={"containerCode": code},
                ).raise_for_status()

            # UI frozen snapshot remains untouched after API run
            snap_still = tab_snapshots.read_snapshot(pdir)
            assert snap_still is not None and snap_still["frozen"] is True
            assert url_a in snap_still["urls"] and url_b in snap_still["urls"]

            # 4. Next UI mode launch restores both frozen tabs in real Chromium 159
            ui_sess2 = launcher.launch(pid, actor="local", temporary_headless=True, launch_mode="ui")
            deadline = time.monotonic() + 8.0
            restored_urls: list[str] = []
            while time.monotonic() < deadline:
                restored_urls = [str(p.get("url") or "") for p in cdp.list_pages(pdir, timeout=3.0)]
                if url_a in restored_urls and url_b in restored_urls:
                    break
                time.sleep(0.25)
            assert url_a in restored_urls
            assert url_b in restored_urls
            launcher.stop(ui_sess2["session_id"], actor="local")
        finally:
            launcher.stop_all_active(actor="test-cleanup")
            hubstudio_compat.bridge.stop()

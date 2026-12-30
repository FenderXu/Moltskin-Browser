"""Unit & integration tests for UI vs. API tab-snapshot lifecycle routing."""

from __future__ import annotations

from pathlib import Path
import types

import pytest
from fastapi.testclient import TestClient

from moltskin.services.core import cdp, chromium, config, db, launcher, main, security, tab_snapshots


@pytest.fixture
def api(data_dir):
    with TestClient(main.app, headers={"Authorization": f"Bearer {security.get_token()}"}) as client:
        yield client


def test_tab_snapshot_classification_and_url_filtering(data_dir):
    assert tab_snapshots.classify_launch_mode("local") == "ui"
    assert tab_snapshots.classify_launch_mode("ui") == "ui"
    assert tab_snapshots.classify_launch_mode("compat:hubstudio") == "api"
    assert tab_snapshots.classify_launch_mode("compat:adspower") == "api"
    assert tab_snapshots.classify_launch_mode("bitbrowser-compat") == "api"
    assert tab_snapshots.classify_launch_mode("agent:side") == "api"
    assert tab_snapshots.classify_launch_mode("local", launch_mode="api") == "api"
    assert tab_snapshots.classify_launch_mode("compat:hubstudio", launch_mode="ui") == "ui"

    filtered = tab_snapshots.filter_snapshot_urls(
        [
            {"type": "page", "url": "https://example.com/a"},
            {"type": "page", "url": "https://example.com/a"},  # duplicate
            {"type": "background_page", "url": "https://ignored.example/bg"},
            {"type": "page", "url": "chrome://newtab/"},
            {"type": "page", "url": "about:blank"},
            {"type": "page", "url": f"http://127.0.0.1:{config.PORT}/session/ss_123"},
            {"type": "page", "url": "https://example.org/b?x=1"},
        ]
    )
    assert filtered == ["https://example.com/a", "https://example.org/b?x=1"]


def _make_fake_process():
    class FakeProc:
        pid = 99123

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            pass

        def kill(self):
            pass

    return FakeProc()


def test_ui_vs_api_launch_and_stop_snapshot_isolation(api, monkeypatch):
    # Create a profile with startup_page="restore"
    prof = api.post(
        "/api/v1/profiles",
        json={"name": "Tab-Routing-Test", "startup_page": "restore"},
    ).raise_for_status().json()["data"]
    pid = prof["id"]
    pdir = Path(prof["user_data_dir"])
    pdir.mkdir(parents=True, exist_ok=True)

    # Seed a frozen UI tab snapshot
    tab_snapshots.write_snapshot(
        pdir,
        ["https://example.com/work-1", "https://example.org/work-2"],
        frozen=True,
        source="ui-stop:local",
    )

    prepare_calls: list[dict] = []

    def fake_prepare_launch(profile_dir, *args, **kwargs):
        prepare_calls.append({"profile_dir": profile_dir, **kwargs})
        return (["/bin/echo", "fake"], "159.0.8154.113")

    monkeypatch.setattr(chromium, "prepare_launch", fake_prepare_launch)
    monkeypatch.setattr(chromium, "check_profile_version", lambda *a, **kw: None)
    monkeypatch.setattr(chromium, "owns_lock", lambda *a, **kw: True)
    monkeypatch.setattr(chromium, "matches_process", lambda *a, **kw: True)
    monkeypatch.setattr(launcher.host_platform, "pid_alive", lambda *a, **kw: True)
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda *a, **kw: _make_fake_process())
    monkeypatch.setattr(launcher, "Thread", lambda *a, **kw: types.SimpleNamespace(start=lambda: None))
    monkeypatch.setattr(cdp, "export_live_cookies", lambda *a, **kw: [])
    monkeypatch.setattr(cdp, "close_browser", lambda *a, **kw: True)

    # 1. API launch MUST NOT inherit frozen UI tabs AND MUST NOT pass restore_last_session=True
    res_api = launcher.launch(pid, actor="compat:hubstudio")
    assert res_api["launch_mode"] == "api"
    assert prepare_calls[-1]["startup_urls"] == ()
    assert prepare_calls[-1]["restore_last_session"] is False

    # Stopping an API session MUST NOT overwrite the frozen UI snapshot
    monkeypatch.setattr(cdp, "list_pages", lambda *a, **kw: [{"type": "page", "url": "https://api-only.example"}])
    # Simulate process gone after close_browser
    monkeypatch.setattr(launcher, "_session_alive", lambda s: False)
    launcher.stop(res_api["session_id"], actor="compat:hubstudio")
    snap_after_api = tab_snapshots.read_snapshot(pdir)
    assert snap_after_api is not None
    assert snap_after_api["frozen"] is True
    assert snap_after_api["urls"] == ["https://example.com/work-1", "https://example.org/work-2"]

    # 2. UI launch MUST restore frozen UI snapshot URLs (and disable duplicate Chromium session restore)
    res_ui = launcher.launch(pid, actor="local")
    assert res_ui["launch_mode"] == "ui"
    assert list(prepare_calls[-1]["startup_urls"]) == [
        "https://example.com/work-1",
        "https://example.org/work-2",
    ]
    assert prepare_calls[-1]["restore_last_session"] is False

    # 3. UI stop freezes live CDP tabs into the snapshot
    alive_flag = {"v": True}
    monkeypatch.setattr(launcher, "_session_alive", lambda s: alive_flag["v"])

    def fake_close(*a, **kw):
        alive_flag["v"] = False
        return True

    monkeypatch.setattr(cdp, "close_browser", fake_close)
    monkeypatch.setattr(
        cdp,
        "list_pages",
        lambda *a, **kw: [{"type": "page", "url": "https://frozen-live.example/dashboard"}],
    )
    launcher.stop(res_ui["session_id"], actor="local")
    snap_frozen = tab_snapshots.read_snapshot(pdir)
    assert snap_frozen is not None
    assert snap_frozen["frozen"] is True
    assert snap_frozen["urls"] == ["https://frozen-live.example/dashboard"]

    # 4. Manual clean exit (user closed last tab without UI stop) stores empty manual-close snapshot
    res_ui2 = launcher.launch(pid, actor="local")
    launcher._finish_session(res_ui2["session_id"], pid, "stopped", observed_exit=True, clean_exit=True)
    snap_manual = tab_snapshots.read_snapshot(pdir)
    assert snap_manual is not None
    assert snap_manual["frozen"] is False
    assert snap_manual["source"] == "manual-close"
    assert snap_manual["urls"] == []

    # 5. Next UI launch after manual close starts clean (no startup_urls, no restore_last_session)
    res_ui3 = launcher.launch(pid, actor="local")
    assert prepare_calls[-1]["startup_urls"] == ()
    assert prepare_calls[-1]["restore_last_session"] is False
    launcher._finish_session(res_ui3["session_id"], pid, "stopped", observed_exit=True, clean_exit=True)

    # 6. Tab snapshot REST endpoints
    g = api.get(f"/api/v1/profiles/{pid}/tab-snapshot").raise_for_status().json()["data"]
    assert g["enabled"] is True
    assert g["snapshot"]["source"] == "manual-close"
    d = api.delete(f"/api/v1/profiles/{pid}/tab-snapshot").raise_for_status().json()["data"]
    assert d["cleared"] is True
    assert api.get(f"/api/v1/profiles/{pid}/tab-snapshot").json()["data"]["snapshot"] is None

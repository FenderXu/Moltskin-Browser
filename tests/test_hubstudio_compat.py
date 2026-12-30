"""Unit & integration tests for Hubstudio Local API compatibility layer & loopback bridge."""

from __future__ import annotations

from pathlib import Path
import socket

import httpx
import pytest
from fastapi.testclient import TestClient

from moltskin.services.core import (
    adspower_compat,
    bitbrowser_compat,
    cdp,
    db,
    hubstudio_compat,
    launcher,
    main,
    security,
)


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def api(data_dir):
    try:
        with TestClient(main.app, headers={"Authorization": f"Bearer {security.get_token()}"}) as client:
            yield client
    finally:
        hubstudio_compat.bridge.stop()
        adspower_compat.bridge.stop()
        bitbrowser_compat.bridge.stop()


def test_hubstudio_compat_crud_and_missing_proxy_fallback(api, monkeypatch):
    # 1. Health check
    h = api.get("/api/v1/compat/hubstudio/api/v1/health").raise_for_status().json()
    assert h["code"] == 0
    assert h["data"]["compat"] == "hubstudio-local-api-v1"
    assert h["data"]["localOnly"] is True

    # 2. Create with missing proxyInfo -> graceful proxyType=0 fallback
    created = api.post(
        "/api/v1/compat/hubstudio/api/v1/env/create",
        json={
            "containerName": "HS-NoProxy-01",
            "groupName": "矩阵组A",
            "remark": "无代理容错测试",
        },
    ).raise_for_status().json()
    assert created["code"] == 0
    env = created["data"]
    code = env["containerCode"]
    pid = env["containerId"]
    assert pid.startswith("pf_")
    assert env["proxyType"] == 0
    assert env["proxyInfo"]["proxyType"] == 0
    assert env["groupName"] == "矩阵组A"

    # 3. List & search by keyword / containerCode / serialNumber
    lst = api.post(
        "/api/v1/compat/hubstudio/api/v1/env/list",
        json={"keyword": "HS-NoProxy", "page": 1, "size": 20},
    ).raise_for_status().json()
    assert lst["code"] == 0
    assert lst["data"]["total"] == 1
    assert lst["data"]["list"][0]["containerCode"] == code

    det = api.post(
        "/api/v1/compat/hubstudio/api/v1/env/detail",
        json={"containerCode": code},
    ).raise_for_status().json()
    assert det["code"] == 0
    assert det["data"]["containerId"] == pid

    # 4. Update with proxy & verify secret not echoed
    upd = api.post(
        "/api/v1/compat/hubstudio/api/v1/env/update",
        json={
            "containerCode": code,
            "containerName": "HS-Updated-01",
            "proxyTypeName": "socks5",
            "proxyHost": "44.55.66.77",
            "proxyPort": 10808,
            "proxyAccount": "hsuser",
            "proxyPassword": "TopSecretHSProxyPass!",
        },
    ).raise_for_status()
    assert "TopSecretHSProxyPass!" not in upd.text
    upd_data = upd.json()
    assert upd_data["code"] == 0
    assert upd_data["data"]["containerName"] == "HS-Updated-01"
    assert upd_data["data"]["proxyType"] == 1
    assert upd_data["data"]["proxyInfo"]["proxyHost"] == "44.55.66.77"

    # 5. Browser start must pass launch_mode="api" and return Hubstudio CDP structure
    launch_calls: list[dict] = []

    def fake_launch(profile_id, actor="local", **kwargs):
        launch_calls.append({"profile_id": profile_id, "actor": actor, **kwargs})
        with db.session() as conn:
            conn.execute("UPDATE profiles SET status='running' WHERE id=?", (profile_id,))
            conn.execute(
                "INSERT INTO sessions(id, profile_id, pid, state, started_at, browser_version) "
                "VALUES ('ss_hs1', ?, 42424, 'running', ?, '159.0.8154.113')",
                (profile_id, db.now()),
            )
        return {"session_id": "ss_hs1", "profile_id": profile_id, "state": "running"}

    def fake_stop_profile(profile_id, actor="local", **kwargs):
        with db.session() as conn:
            conn.execute("UPDATE profiles SET status='ready' WHERE id=?", (profile_id,))
            conn.execute("UPDATE sessions SET state='stopped' WHERE profile_id=?", (profile_id,))
        return {"state": "stopped"}

    monkeypatch.setattr(launcher, "launch", fake_launch)
    monkeypatch.setattr(launcher, "stop_profile", fake_stop_profile)
    monkeypatch.setattr(
        cdp,
        "read_devtools_endpoint",
        lambda pdir, timeout=10.0: {"ws_url": "ws://127.0.0.1:19222/devtools/browser/fake-hs"},
    )

    started = api.post(
        "/api/v1/compat/hubstudio/api/v1/browser/start",
        json={"containerCode": code},
    ).raise_for_status().json()
    assert started["code"] == 0
    assert started["data"]["containerCode"] == code
    assert started["data"]["debuggingPort"] == 19222
    assert started["data"]["ws"]["puppeteer"] == "ws://127.0.0.1:19222/devtools/browser/fake-hs"
    assert started["data"]["launchMode"] == "api"
    assert launch_calls and launch_calls[0]["actor"] == "compat:hubstudio"
    assert launch_calls[0]["launch_mode"] == "api"

    # 6. Active browser status
    st = api.get("/api/v1/compat/hubstudio/api/v1/browser/all-browser-status").raise_for_status().json()
    assert st["code"] == 0
    assert st["data"]["total"] == 1
    assert st["data"]["containers"][0]["debuggingPort"] == 19222

    # 7. Stop & delete
    stopped = api.post(
        "/api/v1/compat/hubstudio/api/v1/browser/stop",
        json={"containerCode": code},
    ).raise_for_status().json()
    assert stopped["code"] == 0

    deleted = api.post(
        "/api/v1/compat/hubstudio/api/v1/env/del",
        json={"containerCodes": [code]},
    ).raise_for_status().json()
    assert deleted["code"] == 0
    assert deleted["data"]["deleted"] == 1


def test_hubstudio_bridge_loopback_guards_and_port_conflict(api):
    # Bridge is OFF by default
    st0 = api.get("/api/v1/compat/hubstudio/status").raise_for_status().json()["data"]
    assert st0["enabled"] is False
    assert st0["running"] is False

    port = _free_loopback_port()
    cfg = api.put(
        "/api/v1/compat/hubstudio/config",
        json={"enabled": True, "port": port},
    ).raise_for_status().json()["data"]
    assert cfg["enabled"] is True
    assert cfg["running"] is True
    assert cfg["port"] == port

    # Direct loopback access works
    with httpx.Client(trust_env=False, timeout=5.0) as hc:
        r_ok = hc.get(f"http://127.0.0.1:{port}/status")
        assert r_ok.status_code == 200
        assert r_ok.json()["code"] == 0

        r_create = hc.post(
            f"http://127.0.0.1:{port}/api/v1/env/create",
            json={"containerName": "Bridge-Env-1"},
        )
        assert r_create.status_code == 200
        assert r_create.json()["code"] == 0

        # DNS rebinding Host header blocked
        r_host = hc.get(f"http://127.0.0.1:{port}/status", headers={"Host": "evil.example:6873"})
        assert r_host.status_code == 403

        # Cross-origin blocked
        r_origin = hc.get(f"http://127.0.0.1:{port}/status", headers={"Origin": "https://evil.example"})
        assert r_origin.status_code == 403

        # Cross-site Sec-Fetch-Site blocked
        r_fetch = hc.get(f"http://127.0.0.1:{port}/status", headers={"Sec-Fetch-Site": "cross-site"})
        assert r_fetch.status_code == 403

    # AdsPower cannot bind to the same port while Hubstudio bridge owns it
    conflict = api.put("/api/v1/compat/adspower/config", json={"enabled": True, "port": port})
    assert conflict.status_code == 409

    # Shut bridge back down
    off = api.put("/api/v1/compat/hubstudio/config", json={"enabled": False, "port": port}).raise_for_status().json()["data"]
    assert off["running"] is False


def test_hubstudio_compat_rbac_and_profile_acl(api):
    # Create two profiles
    p1 = api.post("/api/v1/compat/hubstudio/api/v1/env/create", json={"containerName": "ACL-1"}).json()["data"]
    p2 = api.post("/api/v1/compat/hubstudio/api/v1/env/create", json={"containerName": "ACL-2"}).json()["data"]

    # Mint browser-control token scoped only to p1 (no evaluate, no admin)
    tok = security.create_scoped_token("hs-limited", ["browser-control"], profile_ids=[p1["containerId"]])
    headers = {"Authorization": f"Bearer {tok['token']}"}

    # Cannot modify bridge config (needs admin)
    assert api.put("/api/v1/compat/hubstudio/config", json={"enabled": False}, headers=headers).status_code == 403

    # Cannot start browser without evaluate scope (returns raw CDP ws URL)
    assert api.post(
        "/api/v1/compat/hubstudio/api/v1/browser/start",
        json={"containerCode": p1["containerCode"]},
        headers=headers,
    ).status_code == 403

    # Cannot access p2 detail (outside ACL)
    assert api.post(
        "/api/v1/compat/hubstudio/api/v1/env/detail",
        json={"containerCode": p2["containerCode"]},
        headers=headers,
    ).status_code == 403

    # Can access p1 detail and filtered list only includes p1
    det1 = api.post(
        "/api/v1/compat/hubstudio/api/v1/env/detail",
        json={"containerCode": p1["containerCode"]},
        headers=headers,
    )
    assert det1.status_code == 200
    lst = api.post("/api/v1/compat/hubstudio/api/v1/env/list", json={}, headers=headers).json()["data"]
    assert [item["containerId"] for item in lst["list"]] == [p1["containerId"]]

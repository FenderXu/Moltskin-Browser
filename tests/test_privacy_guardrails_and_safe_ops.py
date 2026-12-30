"""Tests for offline privacy guardrails, offline SVG fallback, and moltskin_safe_ops CLI."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from moltskin.services.core import db, main, proxy_checker, security, updater
from scripts import moltskin_safe_ops as safe_ops


@pytest.fixture
def api(data_dir):
    with TestClient(main.app, headers={"Authorization": f"Bearer {security.get_token()}"}) as client:
        yield client


def test_offline_privacy_mode_blocks_update_checks_and_direct_ip_probes(api, monkeypatch):
    # Default state
    g0 = api.get("/api/v1/system/privacy-guardrails").raise_for_status().json()["data"]
    assert g0["offline_privacy_mode"] is False
    assert g0["effective_update_checks_blocked"] is False

    # Enable strict offline privacy mode via settings API
    api.put("/api/v1/settings", json={"offline_privacy_mode": True}).raise_for_status()
    g1 = api.get("/api/v1/system/privacy-guardrails").raise_for_status().json()["data"]
    assert g1["offline_privacy_mode"] is True
    assert g1["effective_update_checks_blocked"] is True
    assert g1["effective_direct_ip_probe_blocked"] is True

    # Fail test if any outbound HTTP client is invoked
    def _boom(*args, **kwargs):
        raise AssertionError("Outbound network call must be blocked under offline_privacy_mode")

    monkeypatch.setattr(updater.httpx, "Client", _boom)
    monkeypatch.setattr(proxy_checker, "_race_direct_probe_urls", _boom)

    # 1. Updater manager check_for_updates returns isolated result with zero network calls
    upd_res = updater.manager.check_for_updates()
    assert upd_res["channel_isolated"] is True
    assert upd_res["update_channel"] == "offline-blocked"
    assert upd_res["has_update"] is False

    # 2. Passive update-check endpoint returns isolated result with zero network calls
    uc_res = api.get("/api/v1/system/update-check?force=true").raise_for_status().json()["data"]
    assert uc_res["channel_isolated"] is True
    assert uc_res["has_update"] is False

    # 3. Direct host IP probe returns disabled status with zero network calls
    ip_res = proxy_checker.check_direct_ip(force_refresh=True)
    assert ip_res["ok"] is False
    assert ip_res["status"] == "disabled"
    assert ip_res["exit_ip"] is None

    # 4. Individual disable_update_checks also blocks updates even when offline_privacy_mode=False
    api.put(
        "/api/v1/settings",
        json={"offline_privacy_mode": False, "disable_update_checks": True},
    ).raise_for_status()
    upd_res2 = updater.manager.check_for_updates()
    assert upd_res2["channel_isolated"] is True
    assert upd_res2["update_channel"] == "offline-blocked"


def test_web_core_js_syntax_and_offline_svg_fallback():
    core_js = Path(__file__).resolve().parents[1] / "web" / "js" / "core.js"
    src = core_js.read_text(encoding="utf-8")
    assert "_OFFLINE_IMG_FALLBACK_SVG" in src
    assert "offlineFallback" in src
    proc = subprocess.run(["node", "--check", str(core_js)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_safe_ops_snapshot_verify_dry_run_and_rollback(api, tmp_path):
    # Create an initial profile before snapshot
    p1 = api.post("/api/v1/profiles", json={"name": "Before-Change-Profile"}).raise_for_status().json()["data"]
    snap_dir = tmp_path / "ops-snaps"

    # 1. Dry-run writes nothing
    dry = safe_ops.run_snapshot(out_dir=snap_dir, label="pre-upgrade", dry_run=True)
    assert dry["status"] == "dry-run-ok"
    assert dry["db"]["profiles"] >= 1
    assert not snap_dir.exists()

    # 2. Real atomic snapshot creates .zip, .sha256, .manifest.json, and ops-verification.json
    snap = safe_ops.run_snapshot(out_dir=snap_dir, label="pre-upgrade", dry_run=False)
    assert snap["status"] == "verified"
    archive = Path(snap["archive_path"])
    assert archive.is_file()
    assert Path(snap["sha256_path"]).is_file()
    assert Path(snap["manifest_path"]).is_file()
    assert (snap_dir / safe_ops.LEDGER_FILENAME).is_file()

    # 3. Verify passes on intact snapshot
    ver = safe_ops.run_verify(archive)
    assert ver["ok"] is True
    assert ver["sha256_file_match"] is True
    assert ver["manifest_sha256_match"] is True
    assert ver["zip_crc_ok"] is True

    def _profile_names() -> set[str]:
        raw = api.get("/api/v1/profiles").raise_for_status().json()["data"]
        items = raw["items"] if isinstance(raw, dict) and "items" in raw else raw
        return {p["name"] for p in items}

    # 4. Mutate database after snapshot (add another profile)
    p2 = api.post("/api/v1/profiles", json={"name": "After-Change-Profile"}).raise_for_status().json()["data"]
    names_before_restore = _profile_names()
    assert "Before-Change-Profile" in names_before_restore
    assert "After-Change-Profile" in names_before_restore

    # 5. Restore dry-run does not modify database
    dry_res = safe_ops.run_restore(archive, dry_run=True, out_dir=snap_dir)
    assert dry_res["status"] == "dry-run-ok"
    names_still = _profile_names()
    assert "After-Change-Profile" in names_still

    # 6. Real restore creates pre-restore safety snapshot and rolls DB back to snapshot state
    restored = safe_ops.run_restore(archive, dry_run=False, out_dir=snap_dir)
    assert restored["status"] == "restored"
    assert restored["pre_restore_snapshot"] is not None
    assert Path(restored["pre_restore_snapshot"]).is_file()

    names_after_restore = _profile_names()
    assert "Before-Change-Profile" in names_after_restore
    assert "After-Change-Profile" not in names_after_restore

    # 7. List snapshots & verify tampered archive fails verification
    listed = safe_ops.run_list(out_dir=snap_dir)
    assert len(listed["snapshots"]) == 2  # pre-upgrade + pre-restore
    assert all(item["ok"] for item in listed["snapshots"])

    tampered = snap_dir / "tampered.zip"
    tampered.write_bytes(archive.read_bytes() + b"corrupt")
    Path(str(tampered) + ".sha256").write_text(f"{ver['actual_sha256']}  tampered.zip\n", encoding="utf-8")
    bad_ver = safe_ops.run_verify(tampered)
    assert bad_ver["ok"] is False
    assert bad_ver["sha256_file_match"] is False

    # 8. CLI entry point works cleanly via --json
    cli_rc = safe_ops.main(["list", "--out-dir", str(snap_dir), "--json"])
    assert cli_rc == 0

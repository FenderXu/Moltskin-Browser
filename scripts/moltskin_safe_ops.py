#!/usr/bin/env python3
"""Atomic snapshot, dry-run preflight, SHA-256 verification, and 1-click rollback CLI for Moltskin.

Inspired by disciplined pre-change patcher workflows:
- ``snapshot``: validates DB/kernel state, supports ``--dry-run`` without writing,
  creates an atomic ``.zip`` archive via temp file + ``os.replace``, writes a
  companion ``.sha256`` checksum + ``.manifest.json`` (including installed Chromium
  kernel binary digests), and appends an entry to ``ops-verification.json``.
- ``verify``: checks companion ``.sha256``, zip CRC integrity, embedded DB and
  manifest consistency.
- ``restore``: verifies archive checksum first, rejects restore while any profile
  session is running, supports ``--dry-run``, creates an automatic ``pre-restore-*``
  safety snapshot unless ``--skip-pre-backup`` is passed, restores atomically via
  ``moltskin.services.core.backup.restore``, and records verification results.
- ``list``: enumerates stored snapshots with live SHA-256 status.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
from typing import Any
import uuid
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from moltskin import __version__  # noqa: E402
from moltskin.services.core import backup, config, db  # noqa: E402

LEDGER_FILENAME = "ops-verification.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_text(dst: Path, content: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _atomic_move(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(src, dst)
    except OSError as exc:
        if exc.errno != 18:  # EXDEV
            raise
        tmp = dst.with_name(f".{dst.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            shutil.copy2(src, tmp)
            os.replace(tmp, dst)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        src.unlink(missing_ok=True)


def default_snapshots_dir() -> Path:
    return config.DATA_DIR / "safe-ops-snapshots"


def collect_kernel_inventory() -> list[dict[str, Any]]:
    kernels_root = config.DATA_DIR / "kernels"
    if not kernels_root.is_dir():
        return []
    inventory: list[dict[str, Any]] = []
    for entry in sorted(kernels_root.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        binary: Path | None = None
        candidates = (
            entry / "Moltskin Browser.app" / "Contents" / "MacOS" / "Chromium",
            entry / "Chromium.app" / "Contents" / "MacOS" / "Chromium",
            entry / "chrome.exe",
            entry / "chrome",
            entry / "chromium",
        )
        for cand in candidates:
            if cand.is_file() and not cand.is_symlink():
                binary = cand
                break
        item: dict[str, Any] = {
            "version": entry.name,
            "path": str(entry),
            "binary": str(binary) if binary else "",
            "binary_size": binary.stat().st_size if binary else 0,
            "binary_sha256": sha256_file(binary) if binary else "",
        }
        inventory.append(item)
    return inventory


def collect_db_summary() -> dict[str, Any]:
    db_path = config.DB_PATH.resolve()
    if not db_path.is_file():
        return {
            "exists": False,
            "path": str(db_path),
            "size_bytes": 0,
            "sha256": "",
            "profiles": 0,
            "proxies": 0,
            "active_sessions": 0,
        }
    counts = {"profiles": 0, "proxies": 0, "active_sessions": 0}
    integrity = "unknown"
    try:
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=10.0)) as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
            integrity = str(row[0]) if row else "unknown"
            for table, key in (("profiles", "profiles"), ("proxies", "proxies")):
                try:
                    counts[key] = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                except sqlite3.OperationalError:
                    pass
            try:
                counts["active_sessions"] = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM sessions WHERE state IN ('starting','running','stopping')"
                    ).fetchone()[0]
                )
            except sqlite3.OperationalError:
                pass
    except sqlite3.Error as exc:
        integrity = f"error: {exc}"
    return {
        "exists": True,
        "path": str(db_path),
        "size_bytes": db_path.stat().st_size,
        "sha256": sha256_file(db_path),
        "integrity": integrity,
        **counts,
    }


def _append_ledger(out_dir: Path, entry: dict[str, Any]) -> Path:
    ledger_path = out_dir / LEDGER_FILENAME
    history: list[dict[str, Any]] = []
    if ledger_path.is_file():
        try:
            loaded = json.loads(ledger_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                history = loaded
        except (OSError, ValueError):
            history = []
    history.append(entry)
    _atomic_write_text(ledger_path, json.dumps(history, ensure_ascii=False, indent=2) + "\n")
    return ledger_path


def _sanitize_label(raw: str) -> str:
    clean = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in (raw or "").strip())
    return clean.strip("-_")[:40] or "manual"


def run_snapshot(
    *,
    out_dir: Path | None = None,
    label: str = "manual",
    include_profiles: bool = False,
    dry_run: bool = False,
    passphrase: str | None = None,
) -> dict[str, Any]:
    target_dir = (out_dir or default_snapshots_dir()).resolve()
    db_info = collect_db_summary()
    if not db_info["exists"]:
        raise RuntimeError(f"Moltskin database not found: {db_info['path']}")
    kernels = collect_kernel_inventory()
    slug = _sanitize_label(label)
    stamp = _utc_stamp()
    archive_name = f"moltskin-snapshot-{stamp}-{slug}.zip"
    archive_path = target_dir / archive_name
    sha_path = target_dir / f"{archive_name}.sha256"
    manifest_path = target_dir / f"{archive_name}.manifest.json"

    plan: dict[str, Any] = {
        "action": "snapshot",
        "dry_run": bool(dry_run),
        "created_at": _utc_now_iso(),
        "moltskin_version": __version__,
        "label": slug,
        "include_profiles": bool(include_profiles),
        "archive_path": str(archive_path),
        "sha256_path": str(sha_path),
        "manifest_path": str(manifest_path),
        "db": db_info,
        "kernels": kernels,
    }
    if dry_run:
        plan["status"] = "dry-run-ok"
        return plan

    target_dir.mkdir(parents=True, exist_ok=True)
    tmp_archive = backup.create(include_profiles=include_profiles, passphrase=passphrase)
    tmp_dir = tmp_archive.parent
    try:
        _atomic_move(tmp_archive, archive_path)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    digest = sha256_file(archive_path)
    size_bytes = archive_path.stat().st_size
    _atomic_write_text(sha_path, f"{digest}  {archive_name}\n")

    plan["archive_sha256"] = digest
    plan["archive_size_bytes"] = size_bytes
    plan["status"] = "verified"
    _atomic_write_text(manifest_path, json.dumps(plan, ensure_ascii=False, indent=2) + "\n")
    _append_ledger(target_dir, {"action": "snapshot", "at": plan["created_at"], "archive": archive_name, "sha256": digest, "status": "verified"})
    return plan


def run_verify(archive_path: Path) -> dict[str, Any]:
    path = archive_path.resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Snapshot archive not found: {path}")

    actual_sha = sha256_file(path)
    sha_file = path.with_name(path.name + ".sha256")
    expected_sha = ""
    sha_match: bool | None = None
    if sha_file.is_file():
        first_line = sha_file.read_text(encoding="utf-8", errors="replace").strip().splitlines()[0]
        expected_sha = first_line.split()[0].strip().lower()
        sha_match = expected_sha == actual_sha.lower()

    manifest_file = path.with_name(path.name + ".manifest.json")
    manifest_match: bool | None = None
    if manifest_file.is_file():
        try:
            mdata = json.loads(manifest_file.read_text(encoding="utf-8"))
            m_sha = str(mdata.get("archive_sha256") or "").strip().lower()
            if m_sha:
                manifest_match = m_sha == actual_sha.lower()
        except (OSError, ValueError):
            manifest_match = False

    bad_member = None
    has_db = False
    has_inner_manifest = False
    member_count = 0
    with zipfile.ZipFile(path, "r") as zf:
        bad_member = zf.testzip()
        names = zf.namelist()
        member_count = len(names)
        has_db = backup.DB_NAME in names
        has_inner_manifest = backup.MANIFEST in names

    ok = (
        bad_member is None
        and has_db
        and has_inner_manifest
        and (sha_match is not False)
        and (manifest_match is not False)
    )
    return {
        "action": "verify",
        "ok": ok,
        "archive_path": str(path),
        "actual_sha256": actual_sha,
        "expected_sha256": expected_sha,
        "sha256_file_match": sha_match,
        "manifest_sha256_match": manifest_match,
        "zip_crc_ok": bad_member is None,
        "bad_member": bad_member,
        "has_db": has_db,
        "has_inner_manifest": has_inner_manifest,
        "member_count": member_count,
    }


def run_restore(
    archive_path: Path,
    *,
    dry_run: bool = False,
    passphrase: str | None = None,
    skip_pre_backup: bool = False,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    path = archive_path.resolve()
    verification = run_verify(path)
    if not verification["ok"]:
        raise RuntimeError(f"Snapshot verification failed: {verification}")

    db_before = collect_db_summary()
    if db_before["active_sessions"] > 0:
        raise RuntimeError(f"Cannot restore while {db_before['active_sessions']} browser session(s) are active")

    snapshot_dir = (out_dir or path.parent).resolve()
    result: dict[str, Any] = {
        "action": "restore",
        "dry_run": bool(dry_run),
        "at": _utc_now_iso(),
        "archive_path": str(path),
        "verification": verification,
        "db_before": db_before,
        "pre_restore_snapshot": None,
    }
    if dry_run:
        result["status"] = "dry-run-ok"
        return result

    if not skip_pre_backup and db_before["exists"]:
        pre = run_snapshot(
            out_dir=snapshot_dir,
            label="pre-restore",
            include_profiles=False,
            dry_run=False,
        )
        result["pre_restore_snapshot"] = pre["archive_path"]

    restore_report = backup.restore(path.read_bytes(), passphrase=passphrase)
    db_after = collect_db_summary()
    result["restore_report"] = restore_report
    result["db_after"] = db_after
    result["status"] = "restored" if db_after.get("integrity") == "ok" else "restored-check-db"
    _append_ledger(
        snapshot_dir,
        {
            "action": "restore",
            "at": result["at"],
            "archive": path.name,
            "sha256": verification["actual_sha256"],
            "pre_restore_snapshot": result["pre_restore_snapshot"],
            "status": result["status"],
        },
    )
    return result


def run_list(*, out_dir: Path | None = None) -> dict[str, Any]:
    target_dir = (out_dir or default_snapshots_dir()).resolve()
    if not target_dir.is_dir():
        return {"action": "list", "directory": str(target_dir), "snapshots": []}
    items: list[dict[str, Any]] = []
    for zpath in sorted(target_dir.glob("*.zip"), reverse=True):
        ver = run_verify(zpath)
        items.append(
            {
                "name": zpath.name,
                "path": str(zpath),
                "size_bytes": zpath.stat().st_size,
                "ok": ver["ok"],
                "sha256": ver["actual_sha256"],
            }
        )
    return {"action": "list", "directory": str(target_dir), "snapshots": items}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="moltskin_safe_ops",
        description="Atomic snapshot, SHA-256 verification, dry-run, and rollback utility for Moltskin.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Create an atomic verified snapshot before config/kernel changes")
    p_snap.add_argument("--label", default="manual", help="Short label tag for the snapshot filename")
    p_snap.add_argument("--out-dir", type=Path, default=None, help="Directory to store snapshots")
    p_snap.add_argument("--include-profiles", action="store_true", help="Include portable profile Cookies/Storage")
    p_snap.add_argument("--passphrase", default=None, help="Optional passphrase to wrap master encryption key")
    p_snap.add_argument("--dry-run", action="store_true", help="Preflight check only; write no files")
    p_snap.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ver = sub.add_parser("verify", help="Verify snapshot SHA-256, zip CRC, and manifest consistency")
    p_ver.add_argument("archive", type=Path, help="Path to snapshot .zip file")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")

    p_res = sub.add_parser("restore", help="Verify and atomically restore a snapshot with automatic pre-restore backup")
    p_res.add_argument("archive", type=Path, help="Path to snapshot .zip file")
    p_res.add_argument("--out-dir", type=Path, default=None, help="Directory for pre-restore safety snapshot & ledger")
    p_res.add_argument("--passphrase", default=None, help="Passphrase if snapshot wraps master encryption key")
    p_res.add_argument("--skip-pre-backup", action="store_true", help="Skip automatic pre-restore safety snapshot")
    p_res.add_argument("--dry-run", action="store_true", help="Verify and show plan without modifying data")
    p_res.add_argument("--json", action="store_true", help="Emit JSON output")

    p_list = sub.add_parser("list", help="List stored snapshots and their SHA-256 verification status")
    p_list.add_argument("--out-dir", type=Path, default=None, help="Snapshot directory to inspect")
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    db.init_db()
    try:
        if args.command == "snapshot":
            out = run_snapshot(
                out_dir=args.out_dir,
                label=args.label,
                include_profiles=args.include_profiles,
                dry_run=args.dry_run,
                passphrase=args.passphrase,
            )
        elif args.command == "verify":
            out = run_verify(args.archive)
        elif args.command == "restore":
            out = run_restore(
                args.archive,
                dry_run=args.dry_run,
                passphrase=args.passphrase,
                skip_pre_backup=args.skip_pre_backup,
                out_dir=args.out_dir,
            )
        elif args.command == "list":
            out = run_list(out_dir=args.out_dir)
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
    except Exception as exc:  # noqa: BLE001
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print(f"[moltskin-safe-ops] ERROR: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    if args.command == "verify" and not out.get("ok"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

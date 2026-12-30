"""UI vs. API/script tab-snapshot routing (frozen UI snapshots vs. clean API cold starts).

Carried over from real-world multi-account browser lifecycle lessons:
1. Closing a profile from the panel UI (``actor="local"`` / ``"ui"``) freezes the
   currently open HTTP(S) page tabs via CDP before shutdown so the next UI launch
   restores the operator's working tabs.
2. Manually closing the last browser tab/window (clean exit without a UI freeze
   marker) writes an empty ``manual-close`` snapshot so closed URLs never resurrect
   on the next launch.
3. API, compatibility bridge (AdsPower / BitBrowser / Hubstudio), CLI, MCP, and
   automation launches run in ``api`` mode: they never inherit UI tab snapshots or
   force ``--restore-last-session``, and stopping an API session never overwrites
   the user's frozen UI snapshot.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse
import uuid

from . import cdp, config

SNAPSHOT_FILENAME = ".moltskin-tab-snapshot.json"
MAX_SNAPSHOT_URLS = 30

_API_ACTOR_PREFIXES = (
    "compat:",
    "bitbrowser-compat",
    "api:",
    "agent",
    "mcp",
    "cli",
    "scheduler",
    "timeslice",
    "warmup",
    "ecom_",
    "social_",
    "email-otp",
    "memory_governor",
)

_INTERNAL_PANEL_PATHS = (
    "/session/",
    "/runtime",
    "/api/",
    "/workbench",
)


def classify_launch_mode(actor: str = "local", launch_mode: str | None = None) -> Literal["ui", "api"]:
    """Resolve effective launch mode (``'ui'`` or ``'api'``) from explicit flag or actor."""
    raw = str(launch_mode or "").strip().lower()
    if raw in ("ui", "manual", "panel"):
        return "ui"
    if raw in ("api", "script", "automation", "agent", "compat"):
        return "api"
    low_actor = str(actor or "local").strip().lower()
    if any(low_actor.startswith(prefix) for prefix in _API_ACTOR_PREFIXES):
        return "api"
    return "ui"


def is_ui_freeze_actor(actor: str = "local", freeze_tabs: bool | None = None) -> bool:
    """Return True when a stop call should freeze live tabs into the UI snapshot."""
    if freeze_tabs is not None:
        return bool(freeze_tabs)
    return classify_launch_mode(actor) == "ui"


def _is_internal_panel_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return True
    if parsed.scheme not in ("http", "https"):
        return True
    host = (parsed.hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1") and parsed.port == int(config.PORT):
        path = parsed.path or "/"
        if path in ("/", "") or any(path.startswith(pfx) for pfx in _INTERNAL_PANEL_PATHS):
            return True
    return False


def filter_snapshot_urls(pages: Iterable[dict[str, Any] | str]) -> list[str]:
    """Extract deduplicated, user-facing HTTP(S) page URLs safe for restoration."""
    out: list[str] = []
    seen: set[str] = set()
    for item in pages:
        if isinstance(item, dict):
            page_type = str(item.get("type") or "page").strip().lower()
            if page_type != "page":
                continue
            raw_url = str(item.get("url") or "").strip()
        else:
            raw_url = str(item or "").strip()
        if not raw_url or _is_internal_panel_url(raw_url):
            continue
        try:
            validated = config.validate_startup_urls([raw_url])
        except ValueError:
            continue
        for url in validated:
            if url not in seen:
                seen.add(url)
                out.append(url)
                if len(out) >= MAX_SNAPSHOT_URLS:
                    return out
    return out


def snapshot_path(profile_dir: str | Path) -> Path:
    return Path(profile_dir) / SNAPSHOT_FILENAME


def read_snapshot(profile_dir: str | Path) -> dict[str, Any] | None:
    path = snapshot_path(profile_dir)
    if not path.is_file() or path.is_symlink():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    urls = filter_snapshot_urls(raw.get("urls") or [])
    return {
        "urls": urls,
        "frozen": bool(raw.get("frozen", False)),
        "source": str(raw.get("source") or ""),
        "saved_at": str(raw.get("saved_at") or ""),
    }


def write_snapshot(
    profile_dir: str | Path,
    urls: Iterable[dict[str, Any] | str],
    *,
    frozen: bool,
    source: str,
) -> dict[str, Any]:
    pdir = Path(profile_dir)
    pdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    clean_urls = filter_snapshot_urls(urls)
    record = {
        "version": 1,
        "urls": clean_urls,
        "frozen": bool(frozen),
        "source": str(source or ""),
        "saved_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    dst = snapshot_path(pdir)
    tmp = pdir / f".{SNAPSHOT_FILENAME}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        tmp.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return record


def clear_snapshot(profile_dir: str | Path) -> bool:
    path = snapshot_path(profile_dir)
    try:
        if path.exists() or path.is_symlink():
            path.unlink()
            return True
    except OSError:
        pass
    return False


def capture_from_cdp(profile_dir: str | Path, *, timeout: float = 2.0) -> list[str] | None:
    """Capture currently open user page URLs from a live Chromium CDP instance."""
    try:
        pages = cdp.list_pages(profile_dir, timeout=timeout)
    except Exception:  # noqa: BLE001 - CDP may already be gone during shutdown
        return None
    if not isinstance(pages, list):
        return None
    return filter_snapshot_urls(pages)

"""Hubstudio Local API compatibility layer and opt-in loopback bridge (127.0.0.1:6873).

Translates common Hubstudio Local API v1 calls (``/status``, ``/api/v1/health``,
``/api/v1/env/create``, ``/api/v1/env/list``, ``/api/v1/env/detail``,
``/api/v1/env/update``, ``/api/v1/env/del``, ``/api/v1/browser/start``,
``/api/v1/browser/stop``, ``/api/v1/browser/stop-all``,
``/api/v1/browser/all-browser-status``, ``/api/v1/group/list``,
``/api/v1/group/create``) onto Moltskin's native profile database, Chromium
launcher, and CDP endpoint reader so existing Hubstudio RPA / Playwright /
Selenium studio scripts run on Moltskin with minimal or zero changes.

Design choices carried over from real-world Hubstudio automation workflows:
- Missing or empty ``proxyInfo`` / proxy fields gracefully fall back to direct
  (proxyType=0 / no proxy) instead of raising errors at create/start time.
- Browser launches triggered through Hubstudio compatibility routes always pass
  ``actor="compat:hubstudio"`` (API mode) so UI tab-snapshot restoration does
  not clobber or exit automation-opened tabs.
- Environment lookup & list filtering match across ``containerCode`` (external
  ID / profile ID), ``containerId``, ``containerName``, ``keyword``,
  ``searchValue``, and ``serialNumber``.

Security invariants:
- Authenticated routes under ``/api/v1/compat/hubstudio/*`` on the main daemon
  port are governed by Moltskin Bearer tokens, RBAC scopes (``evaluate`` for
  routes returning raw CDP WebSockets, ``browser-control`` / ``admin`` for
  mutations), and per-profile ACLs.
- The legacy unauthenticated port bridge (default ``127.0.0.1:6873``) is
  STRICTLY opt-in (default OFF), binds exclusively to ``127.0.0.1``, validates
  ``Host`` headers against DNS rebinding, and blocks cross-site browser requests
  (``Origin`` / ``Sec-Fetch-Site``).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
from threading import Lock, Thread
from typing import Any
from urllib.parse import parse_qs, urlparse
import uuid

from . import (
    adspower_compat,
    bitbrowser_compat,
    cdp,
    chromium_presets,
    config,
    db,
    default_browser,
    launcher,
    proxy_settings,
    recycle,
    security,
)
from .secret_store import encrypt

BRIDGE_SETTING_KEY = "hubstudio_compat_bridge"
DEFAULT_BRIDGE_PORT = 6873
MAX_BRIDGE_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB

_DIRECT_PROXY_TYPES = frozenset({"", "0", "noproxy", "none", "no_proxy", "direct", "local", "不使用代理"})
_PROTOCOL_MAP = {
    "http": "http",
    "https": "https",
    "socks": "socks5",
    "socks5": "socks5",
    "socks5-tls": "socks5-tls",
    "ssh": "socks5",
}


class ProfileACLDeniedError(PermissionError):
    """Raised when a scoped token targets a profile outside its ACL."""


def _ok(data: Any = None, msg: str = "success") -> dict[str, Any]:
    out: dict[str, Any] = {"code": 0, "msg": msg}
    if data is not None:
        out["data"] = data
    return out


def _err(msg: str, code: int = -1) -> dict[str, Any]:
    return {"code": code, "msg": str(msg)}


def _assert_profile_allowed(profile_id: str, allowed_profile_ids: frozenset[str] | None) -> None:
    if allowed_profile_ids is not None and profile_id not in allowed_profile_ids:
        raise ProfileACLDeniedError(f"当前 token 无权访问环境 {profile_id}")


def _profile_base_query() -> str:
    return (
        "SELECT p.*, g.name AS group_name, "
        "px.name AS px_name, px.protocol AS px_protocol, px.host AS px_host, "
        "px.port AS px_port, px.username AS px_username, px.exit_ip AS px_exit_ip, "
        "px.country AS px_country, px.timezone AS px_timezone "
        "FROM profiles p "
        "LEFT JOIN groups g ON g.id = p.group_id "
        "LEFT JOIN proxies px ON px.id = p.proxy_id"
    )


def _profile_seq_map(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT id FROM profiles WHERE id != ? "
        "ORDER BY CASE WHEN sort_order > 0 THEN 0 ELSE 1 END, sort_order ASC, created_at ASC, id ASC",
        (default_browser.DEFAULT_BROWSER_ID,),
    ).fetchall()
    return {str(r["id"]): idx for idx, r in enumerate(rows, start=1)}


def _extract_container_ref(params: dict[str, Any]) -> tuple[str, str]:
    ref = str(
        params.get("containerCode")
        or params.get("container_code")
        or params.get("containerId")
        or params.get("container_id")
        or params.get("envId")
        or params.get("profile_id")
        or params.get("id")
        or ""
    ).strip()
    serial = str(
        params.get("serialNumber")
        or params.get("serial_number")
        or params.get("seq")
        or ""
    ).strip()
    return ref, serial


def _resolve_profile(
    conn: sqlite3.Connection,
    *,
    container_ref: str = "",
    serial_number: str = "",
) -> tuple[sqlite3.Row | None, int]:
    ref = str(container_ref or "").strip()
    sn = str(serial_number or "").strip()
    seq_map = _profile_seq_map(conn)

    if ref:
        for col, sql in (
            ("id", " WHERE p.id = ?"),
            ("external_id", " WHERE LOWER(p.external_id) = LOWER(?)"),
            ("name", " WHERE p.name = ?"),
        ):
            row = conn.execute(_profile_base_query() + sql, (ref,)).fetchone()
            if row is not None:
                return row, seq_map.get(str(row["id"]), 0)
        if ref.isdigit():
            target_seq = int(ref)
            for pid, idx in seq_map.items():
                if idx == target_seq:
                    row = conn.execute(_profile_base_query() + " WHERE p.id = ?", (pid,)).fetchone()
                    if row is not None:
                        return row, idx

    if sn:
        if sn.isdigit():
            target_seq = int(sn)
            for pid, idx in seq_map.items():
                if idx == target_seq:
                    row = conn.execute(_profile_base_query() + " WHERE p.id = ?", (pid,)).fetchone()
                    if row is not None:
                        return row, idx
        row = conn.execute(_profile_base_query() + " WHERE LOWER(p.external_id) = LOWER(?)", (sn,)).fetchone()
        if row is not None:
            return row, seq_map.get(str(row["id"]), 0)
    return None, 0


def _container_code_for(row: sqlite3.Row) -> str:
    ext_id = str(row["external_id"] or "").strip() if "external_id" in row.keys() else ""
    return ext_id or str(row["id"])


def _serialize_env(row: sqlite3.Row, *, seq: int = 1) -> dict[str, Any]:
    pid = str(row["id"])
    code = _container_code_for(row)
    has_proxy = bool(row["proxy_id"] and row["px_host"] and row["px_port"])
    proxy_info: dict[str, Any] = {
        "proxyType": 1 if has_proxy else 0,
        "proxyTypeName": str(row["px_protocol"] or "noproxy") if has_proxy else "noproxy",
        "proxyHost": str(row["px_host"] or "") if has_proxy else "",
        "proxyPort": int(row["px_port"] or 0) if has_proxy else 0,
        "proxyAccount": str(row["px_username"] or "") if has_proxy else "",
        "exitIp": str(row["px_exit_ip"] or "") if has_proxy else "",
        "country": str(row["px_country"] or "") if has_proxy else "",
        "timezone": str(row["px_timezone"] or "") if has_proxy else "",
    }
    return {
        "containerCode": code,
        "containerId": pid,
        "envId": pid,
        "id": pid,
        "serialNumber": seq,
        "containerName": str(row["name"] or ""),
        "remark": str(row["remark"] or ""),
        "groupId": str(row["group_id"] or ""),
        "groupName": str(row["group_name"] or ""),
        "status": str(row["status"] or "ready"),
        "proxyType": proxy_info["proxyType"],
        "proxyInfo": proxy_info,
        "browserLanguage": str(row["browser_language"] or ""),
        "browserTimezone": str(row["browser_timezone"] or ""),
        "createdAt": str(row["created_at"] or ""),
        "updatedAt": str(row["updated_at"] or ""),
        "localOnly": True,
    }


def _extract_devtools_ws_url(endpoint: Any) -> str:
    if isinstance(endpoint, tuple) and len(endpoint) == 2:
        port, ws_path = endpoint
        return f"ws://127.0.0.1:{int(port)}{ws_path}"
    if isinstance(endpoint, str):
        return endpoint
    if isinstance(endpoint, dict):
        return str(endpoint.get("ws_url") or endpoint.get("webSocketDebuggerUrl") or "")
    return str(getattr(endpoint, "ws_url", "") or "")


def _parse_ws_endpoint(ws_url: str) -> tuple[str, int | None]:
    parsed = urlparse(ws_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    http_addr = f"{host}:{port}" if port else host
    return http_addr, port


def _resolve_hubstudio_proxy(
    conn: sqlite3.Connection,
    payload: dict[str, Any],
    ts: str,
) -> tuple[str | None, bool, str | None]:
    """Parse optional Hubstudio proxy fields with safe fallback to no proxy (proxyType=0)."""
    raw_info = payload.get("proxyInfo")
    src = raw_info if isinstance(raw_info, dict) else payload

    proxy_keys = (
        "proxyInfo",
        "proxyType",
        "proxyTypeName",
        "asDynamicType",
        "proxyHost",
        "proxyPort",
        "proxyAccount",
        "proxyPassword",
        "proxy_host",
        "proxy_port",
    )
    if not any(k in payload for k in proxy_keys):
        return None, False, None

    if raw_info is None and "proxyInfo" in payload and not any(k in payload for k in proxy_keys[1:]):
        return None, True, None

    raw_type = str(
        src.get("proxyTypeName")
        or src.get("proxy_type")
        or src.get("protocol")
        or src.get("proxyType")
        or ""
    ).strip().lower()
    host = str(src.get("proxyHost") or src.get("proxy_host") or src.get("host") or "").strip()
    raw_port = src.get("proxyPort") if src.get("proxyPort") is not None else (src.get("proxy_port") or src.get("port"))

    # Missing proxyInfo or direct/empty proxyType gracefully falls back to 0 (no proxy).
    if raw_type in _DIRECT_PROXY_TYPES and not host:
        return None, True, None
    if not host and raw_port in (None, "", 0, "0"):
        return None, True, None
    if not host:
        return None, False, "proxyHost is required when configuring a proxy"

    try:
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError("port out of range")
    except (TypeError, ValueError):
        return None, False, f"Invalid proxyPort: {raw_port}"

    protocol = _PROTOCOL_MAP.get(raw_type, "http" if raw_type in ("1", "2", "") else "")
    if not protocol:
        return None, False, f"Unsupported Hubstudio proxyTypeName: {raw_type}"

    username = str(src.get("proxyAccount") or src.get("proxy_user") or src.get("username") or "").strip()
    password = str(src.get("proxyPassword") or src.get("proxy_password") or src.get("password") or "")
    try:
        proxy_settings.chromium_proxy_server(
            {"protocol": protocol, "host": host, "port": port, "username": username, "password": password}
        )
    except ValueError as exc:
        return None, False, f"Invalid proxy configuration: {exc}"

    enc_pwd = encrypt(password) if password else ""
    existing = conn.execute(
        "SELECT id FROM proxies WHERE protocol=? AND host=? AND port=? AND COALESCE(username,'')=? LIMIT 1",
        (protocol, host, port, username),
    ).fetchone()
    if existing is not None:
        if password:
            conn.execute("UPDATE proxies SET password=?, updated_at=? WHERE id=?", (enc_pwd, ts, existing["id"]))
        return str(existing["id"]), True, None

    px_id = f"px_{uuid.uuid4().hex[:10]}"
    px_name = f"{protocol}://{host}:{port}"
    conn.execute(
        "INSERT INTO proxies(id, name, protocol, host, port, username, password, status, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'unchecked', ?, ?)",
        (px_id, px_name, protocol, host, port, username, enc_pwd, ts, ts),
    )
    return px_id, True, None


def _resolve_or_create_group(conn: sqlite3.Connection, payload: dict[str, Any], ts: str) -> str | None:
    gid = str(payload.get("groupId") or payload.get("group_id") or "").strip()
    gname = str(payload.get("groupName") or payload.get("group_name") or "").strip()[:80]
    if gid:
        row = conn.execute("SELECT id FROM groups WHERE id=?", (gid,)).fetchone()
        if row is not None:
            return str(row["id"])
    if gname:
        row = conn.execute("SELECT id FROM groups WHERE name=?", (gname,)).fetchone()
        if row is not None:
            return str(row["id"])
        new_gid = f"grp_{uuid.uuid4().hex[:10]}"
        conn.execute(
            "INSERT INTO groups(id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
            (new_gid, gname, ts, ts),
        )
        return new_gid
    return None


def op_status() -> dict[str, Any]:
    return _ok(
        {
            "status": "Active",
            "engine": "Moltskin Chromium",
            "compat": "hubstudio-local-api-v1",
            "localOnly": True,
        }
    )


def op_env_create(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    raw_name = str(body.get("containerName") or body.get("name") or "").strip()[:80]
    if not raw_name:
        raw_name = f"HubEnv-{uuid.uuid4().hex[:6]}"
    remark = str(body.get("remark") or "").strip()[:500]
    custom_code = str(body.get("containerCode") or body.get("container_code") or "").strip()[:64]

    ts = db.now()
    profile_id = f"pf_{uuid.uuid4().hex[:10]}"
    container_code = custom_code or f"hs_{uuid.uuid4().hex[:10]}"
    user_data_dir = str(config.PROFILES_DIR / profile_id)

    custom_ua = str(body.get("ua") or body.get("userAgent") or "").strip()
    if custom_ua:
        try:
            custom_ua = config.validate_chromium_user_agent(custom_ua)
        except ValueError as exc:
            return _err(f"Invalid User-Agent: {exc}")

    tz = str(body.get("timezone") or body.get("browserTimezone") or "").strip()
    if tz and not config.valid_browser_timezone(tz):
        return _err(f"Invalid timezone: {tz}")
    lang = str(body.get("language") or body.get("browserLanguage") or "").strip()
    locale_auto = 0 if (tz or lang) else 1

    os_fam = chromium_presets.infer_os_family(custom_ua) or chromium_presets.infer_os_family(str(body.get("os") or "")) or "auto"

    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        used_sigs = chromium_presets.load_existing_hardware_signatures(conn)
        preset = chromium_presets.generate_chromium_preset(os_fam, exclude_signatures=used_sigs)
        final_name = db.available_profile_name(conn, raw_name)
        group_id = _resolve_or_create_group(conn, body, ts)
        proxy_id, _, px_err = _resolve_hubstudio_proxy(conn, body, ts)
        if px_err:
            return _err(px_err)

        conn.execute(
            "INSERT INTO profiles("
            "id, name, group_id, proxy_id, tags, remark, os, fingerprint, user_data_dir, headless, status, "
            "created_at, updated_at, engine, chromium_user_agent, browser_language, browser_timezone, locale_auto, "
            "chromium_platform, chromium_webgl, chromium_screen, chromium_hardware_concurrency, chromium_device_memory, "
            "external_id"
            ") VALUES (?, ?, ?, ?, '[]', ?, 'native', '{}', ?, 0, 'ready', ?, ?, 'chromium', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                profile_id,
                final_name,
                group_id,
                proxy_id,
                remark,
                user_data_dir,
                ts,
                ts,
                custom_ua,
                lang,
                tz,
                locale_auto,
                str(preset.get("chromium_platform") or ""),
                str(preset.get("chromium_webgl") or ""),
                str(preset.get("chromium_screen") or ""),
                int(preset.get("chromium_hardware_concurrency") or 0),
                int(preset.get("chromium_device_memory") or 0),
                container_code,
            ),
        )
        row = conn.execute(_profile_base_query() + " WHERE p.id=?", (profile_id,)).fetchone()
        seq = _profile_seq_map(conn).get(profile_id, 1)

    db.log("compat.hubstudio.env_create", profile_id, {"containerCode": container_code, "name": final_name})
    return _ok(_serialize_env(row, seq=seq) if row is not None else {"containerCode": container_code, "containerId": profile_id})


def op_env_list(
    params: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    q = params if isinstance(params, dict) else {}
    try:
        page = max(1, int(q.get("page") or q.get("current") or 1))
    except (TypeError, ValueError):
        page = 1
    try:
        size = min(200, max(1, int(q.get("size") or q.get("pageSize") or q.get("page_size") or 50)))
    except (TypeError, ValueError):
        size = 50

    container_codes_raw = q.get("containerCodes") or q.get("container_codes")
    code_filter: set[str] = set()
    if isinstance(container_codes_raw, list):
        code_filter = {str(x).strip().lower() for x in container_codes_raw if str(x).strip()}
    elif isinstance(container_codes_raw, str) and container_codes_raw.strip():
        code_filter = {x.strip().lower() for x in container_codes_raw.split(",") if x.strip()}

    ref, serial = _extract_container_ref(q)
    keyword = str(
        q.get("containerName")
        or q.get("keyword")
        or q.get("searchValue")
        or q.get("search")
        or ""
    ).strip().lower()
    group_name = str(q.get("groupName") or q.get("group_name") or "").strip().lower()

    with db.session() as conn:
        seq_map = _profile_seq_map(conn)
        rows = conn.execute(
            _profile_base_query()
            + " WHERE p.id != ? ORDER BY CASE WHEN p.sort_order > 0 THEN 0 ELSE 1 END, "
            "p.sort_order ASC, p.created_at DESC, p.id ASC",
            (default_browser.DEFAULT_BROWSER_ID,),
        ).fetchall()

    matched: list[dict[str, Any]] = []
    for row in rows:
        pid = str(row["id"])
        if allowed_profile_ids is not None and pid not in allowed_profile_ids:
            continue
        seq = seq_map.get(pid, 0)
        code = _container_code_for(row)
        name = str(row["name"] or "")
        gname = str(row["group_name"] or "")

        if code_filter and code.lower() not in code_filter and pid.lower() not in code_filter:
            continue
        if ref and ref.lower() not in (pid.lower(), code.lower(), name.lower()) and str(seq) != ref:
            continue
        if serial and str(seq) != serial:
            continue
        if group_name and group_name not in gname.lower():
            continue
        if keyword:
            haystack = f"{name} {pid} {code} {seq} {row['remark'] or ''}".lower()
            if keyword not in haystack:
                continue
        matched.append(_serialize_env(row, seq=seq))

    total = len(matched)
    offset = (page - 1) * size
    page_items = matched[offset : offset + size]
    return _ok({"list": page_items, "total": total, "page": page, "size": size})


def op_env_detail(
    params: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    q = params if isinstance(params, dict) else {}
    ref, serial = _extract_container_ref(q)
    if not ref and not serial:
        return _err("containerCode or serialNumber is required")
    with db.session() as conn:
        row, seq = _resolve_profile(conn, container_ref=ref, serial_number=serial)
    if row is None:
        return _err(f"Environment not found: {ref or serial}")
    _assert_profile_allowed(str(row["id"]), allowed_profile_ids)
    return _ok(_serialize_env(row, seq=seq or 1))


def op_env_update(
    payload: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    ref, serial = _extract_container_ref(body)
    if not ref and not serial:
        return _err("containerCode is required")

    ts = db.now()
    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row, seq = _resolve_profile(conn, container_ref=ref, serial_number=serial)
        if row is None:
            return _err(f"Environment not found: {ref or serial}")
        pid = str(row["id"])
        _assert_profile_allowed(pid, allowed_profile_ids)

        updates: list[str] = ["updated_at=?"]
        vals: list[Any] = [ts]

        if "containerName" in body or "name" in body:
            new_name = str(body.get("containerName") or body.get("name") or "").strip()[:80]
            if new_name:
                updates.append("name=?")
                vals.append(new_name)
        if "remark" in body:
            updates.append("remark=?")
            vals.append(str(body.get("remark") or "").strip()[:500])
        if "groupId" in body or "groupName" in body or "group_id" in body or "group_name" in body:
            gid = _resolve_or_create_group(conn, body, ts)
            updates.append("group_id=?")
            vals.append(gid)
        if "ua" in body or "userAgent" in body:
            raw_ua = str(body.get("ua") or body.get("userAgent") or "").strip()
            if raw_ua:
                try:
                    raw_ua = config.validate_chromium_user_agent(raw_ua)
                except ValueError as exc:
                    return _err(f"Invalid User-Agent: {exc}")
            updates.append("chromium_user_agent=?")
            vals.append(raw_ua)
        if "timezone" in body or "browserTimezone" in body:
            tz = str(body.get("timezone") or body.get("browserTimezone") or "").strip()
            if tz and not config.valid_browser_timezone(tz):
                return _err(f"Invalid timezone: {tz}")
            updates.append("browser_timezone=?")
            vals.append(tz)
            if tz:
                updates.append("locale_auto=?")
                vals.append(0)
        if "language" in body or "browserLanguage" in body:
            lang = str(body.get("language") or body.get("browserLanguage") or "").strip()
            updates.append("browser_language=?")
            vals.append(lang)
            if lang:
                updates.append("locale_auto=?")
                vals.append(0)

        px_id, should_upd_px, px_err = _resolve_hubstudio_proxy(conn, body, ts)
        if px_err:
            return _err(px_err)
        if should_upd_px:
            updates.append("proxy_id=?")
            vals.append(px_id)

        conn.execute(f"UPDATE profiles SET {', '.join(updates)} WHERE id=?", (*vals, pid))
        updated_row = conn.execute(_profile_base_query() + " WHERE p.id=?", (pid,)).fetchone()

    db.log("compat.hubstudio.env_update", pid, {})
    return _ok(_serialize_env(updated_row, seq=seq or 1) if updated_row is not None else {"containerId": pid})


def op_env_delete(
    payload: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    raw_codes = body.get("containerCodes") or body.get("container_codes")
    refs: list[str] = []
    if isinstance(raw_codes, list):
        refs = [str(x).strip() for x in raw_codes if str(x).strip()]
    else:
        single_ref, _ = _extract_container_ref(body)
        if single_ref:
            refs = [single_ref]
    if not refs:
        return _err("containerCode or containerCodes is required")

    target_pids: list[str] = []
    with db.session() as conn:
        for ref in refs:
            row, _ = _resolve_profile(conn, container_ref=ref)
            if row is None:
                return _err(f"Environment not found: {ref}")
            pid = str(row["id"])
            if pid == default_browser.DEFAULT_BROWSER_ID:
                return _err("Cannot delete personal default browser")
            _assert_profile_allowed(pid, allowed_profile_ids)
            target_pids.append(pid)

    for pid in dict.fromkeys(target_pids):
        try:
            recycle.archive(pid)
        except Exception as exc:  # noqa: BLE001
            detail = getattr(exc, "detail", None)
            msg = detail.get("message") if isinstance(detail, dict) else str(exc)
            return _err(f"Failed to delete {pid}: {msg}")

    db.log("compat.hubstudio.env_delete", None, {"count": len(target_pids)})
    return _ok({"deleted": len(target_pids)})


def op_browser_start(
    params: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    q = params if isinstance(params, dict) else {}
    ref, serial = _extract_container_ref(q)
    if not ref and not serial:
        return _err("containerCode or serialNumber is required")

    with db.session() as conn:
        row, _ = _resolve_profile(conn, container_ref=ref, serial_number=serial)
    if row is None:
        return _err(f"Environment not found: {ref or serial}")

    pid = str(row["id"])
    _assert_profile_allowed(pid, allowed_profile_ids)
    headless_flag = str(q.get("isHeadless") or q.get("headless") or "0").strip().lower() in ("1", "true")
    profile_dir = config.stored_profile_directory(pid, row["user_data_dir"])

    already_live = False
    if row["status"] == "running":
        with db.session() as conn:
            active_sess = launcher._active_session(conn, pid)
        if active_sess is None or launcher._session_alive(active_sess):
            try:
                cdp.read_devtools_endpoint(profile_dir, timeout=0.6)
                already_live = True
            except cdp.CDPError:
                already_live = False

    if not already_live:
        try:
            launcher.launch(
                pid,
                actor="compat:hubstudio",
                temporary_headless=headless_flag,
                launch_mode="api",
            )
        except launcher.LaunchError as exc:
            return _err(f"{exc.code}: {exc.message}")
        except Exception as exc:  # noqa: BLE001
            return _err(str(exc))

    try:
        ep = cdp.read_devtools_endpoint(profile_dir, timeout=10.0)
    except cdp.CDPError as exc:
        return _err(f"Browser launched but DevTools endpoint unavailable: {exc}")

    ws_url = _extract_devtools_ws_url(ep)
    http_addr, debug_port = _parse_ws_endpoint(ws_url)
    with db.session() as conn:
        active_sess = launcher._active_session(conn, pid)
    browser_pid = int(active_sess["pid"]) if active_sess and active_sess["pid"] else None
    code = _container_code_for(row)
    return _ok(
        {
            "containerCode": code,
            "containerId": pid,
            "profileId": pid,
            "debuggingPort": debug_port,
            "http": http_addr,
            "ws": {
                "puppeteer": ws_url,
                "selenium": http_addr,
            },
            "webdriver": adspower_compat._webdriver_binary_hint(str(row["chromium_version"] or "")),
            "pid": browser_pid,
            "proxyType": 1 if row["proxy_id"] else 0,
            "launchMode": "api",
        }
    )


def op_browser_stop(
    params: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    q = params if isinstance(params, dict) else {}
    ref, serial = _extract_container_ref(q)
    if not ref and not serial:
        return _err("containerCode or serialNumber is required")

    with db.session() as conn:
        row, _ = _resolve_profile(conn, container_ref=ref, serial_number=serial)
    if row is None:
        return _err(f"Environment not found: {ref or serial}")

    pid = str(row["id"])
    _assert_profile_allowed(pid, allowed_profile_ids)
    try:
        launcher.stop_profile(pid, actor="compat:hubstudio")
    except launcher.LaunchError as exc:
        if exc.code not in ("SESSION_NOT_FOUND", "NOT_RUNNING"):
            return _err(f"{exc.code}: {exc.message}")
    return _ok({"containerCode": _container_code_for(row), "containerId": pid})


def op_browser_stop_all(
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    if allowed_profile_ids is not None:
        stopped = 0
        for pid in sorted(allowed_profile_ids):
            try:
                launcher.stop_profile(pid, actor="compat:hubstudio")
                stopped += 1
            except launcher.LaunchError:
                continue
        return _ok({"stoppedCount": stopped})

    res = launcher.stop_all_active(actor="compat:hubstudio")
    return _ok({"stoppedCount": int(res.get("stopped_count") or 0), "errors": res.get("errors") or []})


def op_browser_all_status(
    params: dict[str, Any] | None = None,
    *,
    allowed_profile_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    q = params if isinstance(params, dict) else {}
    raw_codes = q.get("containerCodes") or q.get("container_codes")
    code_filter: set[str] = set()
    if isinstance(raw_codes, list):
        code_filter = {str(x).strip().lower() for x in raw_codes if str(x).strip()}
    elif isinstance(raw_codes, str) and raw_codes.strip():
        code_filter = {x.strip().lower() for x in raw_codes.split(",") if x.strip()}

    with db.session() as conn:
        rows = conn.execute(
            "SELECT s.id AS session_id, s.profile_id, s.pid, s.state, p.name, p.external_id, p.user_data_dir "
            "FROM sessions s JOIN profiles p ON p.id = s.profile_id "
            "WHERE s.state IN ('starting', 'running', 'stopping') ORDER BY s.started_at DESC"
        ).fetchall()

    items: list[dict[str, Any]] = []
    for r in rows:
        pid = str(r["profile_id"])
        if allowed_profile_ids is not None and pid not in allowed_profile_ids:
            continue
        code = str(r["external_id"] or "").strip() or pid
        if code_filter and code.lower() not in code_filter and pid.lower() not in code_filter:
            continue
        pdir = config.stored_profile_directory(pid, r["user_data_dir"])
        ws_url = ""
        http_addr = ""
        debug_port = None
        try:
            ep = cdp.read_devtools_endpoint(pdir, timeout=0.5)
            ws_url = _extract_devtools_ws_url(ep)
            http_addr, debug_port = _parse_ws_endpoint(ws_url)
        except cdp.CDPError:
            pass
        items.append(
            {
                "containerCode": code,
                "containerId": pid,
                "containerName": str(r["name"] or ""),
                "status": "Active" if r["state"] == "running" else str(r["state"]),
                "pid": r["pid"],
                "debuggingPort": debug_port,
                "http": http_addr,
                "ws": {"puppeteer": ws_url, "selenium": http_addr} if ws_url else {},
            }
        )
    return _ok({"containers": items, "total": len(items)})


def op_group_list(params: dict[str, Any] | None = None) -> dict[str, Any]:
    q = params if isinstance(params, dict) else {}
    gname = str(q.get("groupName") or q.get("group_name") or "").strip().lower()
    with db.session() as conn:
        rows = conn.execute("SELECT id, name FROM groups ORDER BY sort_order ASC, created_at ASC").fetchall()
    items = [
        {"groupId": str(r["id"]), "groupName": str(r["name"])}
        for r in rows
        if not gname or gname in str(r["name"] or "").lower()
    ]
    return _ok({"list": items, "total": len(items)})


def op_group_create(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    name = str(body.get("groupName") or body.get("group_name") or "").strip()[:80]
    if not name:
        return _err("groupName is required")
    ts = db.now()
    with db.session() as conn:
        existing = conn.execute("SELECT id, name FROM groups WHERE name=?", (name,)).fetchone()
        if existing is not None:
            return _ok({"groupId": str(existing["id"]), "groupName": str(existing["name"])})
        gid = f"grp_{uuid.uuid4().hex[:10]}"
        conn.execute(
            "INSERT INTO groups(id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
            (gid, name, ts, ts),
        )
    return _ok({"groupId": gid, "groupName": name})


def dispatch_compat_request(
    method: str,
    path: str,
    query_params: dict[str, Any],
    body: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    clean = "/" + (path or "").strip("/")
    m = method.upper()
    merged = {**query_params, **(body if isinstance(body, dict) else {})}

    if clean in ("/", "/status", "/api/v1/health"):
        return 200, op_status()

    if m in ("GET", "POST"):
        if clean == "/api/v1/browser/start":
            return 200, op_browser_start(merged)
        if clean == "/api/v1/browser/stop":
            return 200, op_browser_stop(merged)
        if clean == "/api/v1/browser/stop-all":
            return 200, op_browser_stop_all()
        if clean == "/api/v1/browser/all-browser-status":
            return 200, op_browser_all_status(merged)
        if clean == "/api/v1/env/list":
            return 200, op_env_list(merged)
        if clean == "/api/v1/env/detail":
            return 200, op_env_detail(merged)
        if clean == "/api/v1/group/list":
            return 200, op_group_list(merged)

    if m == "POST":
        if clean == "/api/v1/env/create":
            return 200, op_env_create(body)
        if clean == "/api/v1/env/update":
            return 200, op_env_update(body)
        if clean in ("/api/v1/env/del", "/api/v1/env/delete"):
            return 200, op_env_delete(body)
        if clean == "/api/v1/group/create":
            return 200, op_group_create(body)
        return 404, _err(f"Unsupported Hubstudio POST endpoint: {clean}")

    if m == "GET":
        return 404, _err(f"Unsupported Hubstudio GET endpoint: {clean}")
    return 405, _err(f"Unsupported HTTP method: {m}")


def load_bridge_config() -> dict[str, Any]:
    raw = db.get_setting(BRIDGE_SETTING_KEY)
    if not isinstance(raw, dict):
        return {"enabled": False, "port": DEFAULT_BRIDGE_PORT}
    try:
        port = int(raw.get("port") or DEFAULT_BRIDGE_PORT)
    except (TypeError, ValueError):
        port = DEFAULT_BRIDGE_PORT
    if not (1024 <= port <= 65535) or port == config.PORT:
        port = DEFAULT_BRIDGE_PORT
    return {"enabled": bool(raw.get("enabled", False)), "port": port}


def save_bridge_config(enabled: bool, port: int = DEFAULT_BRIDGE_PORT) -> dict[str, Any]:
    if not (1024 <= port <= 65535) or port == config.PORT:
        raise ValueError(f"兼容端口必须在 1024–65535 之间且不能与 Moltskin 主端口 {config.PORT} 冲突")
    bb_status = bitbrowser_compat.bridge.status()
    if bb_status.get("enabled") and int(bb_status.get("port") or 0) == int(port):
        raise ValueError(f"端口 {port} 已分配给 BitBrowser 兼容端口，请更换其他端口")
    ap_status = adspower_compat.bridge.status()
    if ap_status.get("enabled") and int(ap_status.get("port") or 0) == int(port):
        raise ValueError(f"端口 {port} 已分配给 AdsPower 兼容端口，请更换其他端口")
    cfg = {"enabled": bool(enabled), "port": int(port)}
    db.set_setting(BRIDGE_SETTING_KEY, cfg)
    return cfg


class _ReusableLoopbackHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _make_bridge_handler(expected_port: int):
    allowed_hosts = {
        f"127.0.0.1:{expected_port}",
        f"localhost:{expected_port}",
        f"[::1]:{expected_port}",
        "127.0.0.1",
        "localhost",
    }

    class _HubstudioBridgeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _check_local_guards(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host and host not in allowed_hosts:
                self._send_json(403, _err("Forbidden Host header"))
                return False
            origin = (self.headers.get("Origin") or "").strip()
            if origin and not security.is_allowed_origin(origin):
                self._send_json(403, _err("Cross-origin browser access to local Hubstudio bridge is forbidden"))
                return False
            fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if fetch_site == "cross-site":
                self._send_json(403, _err("Cross-site browser fetch to local Hubstudio bridge is forbidden"))
                return False
            return True

        def _query_dict(self) -> dict[str, str]:
            qs = parse_qs(urlparse(self.path).query, keep_blank_values=False)
            return {k: vals[-1] for k, vals in qs.items() if vals}

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_local_guards():
                return
            parsed = urlparse(self.path)
            try:
                status, body = dispatch_compat_request("GET", parsed.path, self._query_dict(), {})
            except Exception as exc:  # noqa: BLE001
                status, body = 500, _err(str(exc))
            self._send_json(status, body)

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_local_guards():
                return
            try:
                content_len = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._send_json(400, _err("Invalid Content-Length"))
                return
            if content_len < 0 or content_len > MAX_BRIDGE_BODY_BYTES:
                self._send_json(413, _err("Request body exceeds 2 MB limit"))
                return
            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            payload: dict[str, Any] = {}
            if raw_body.strip():
                try:
                    decoded = json.loads(raw_body.decode("utf-8"))
                    if not isinstance(decoded, dict):
                        self._send_json(400, _err("Request body must be a JSON object"))
                        return
                    payload = decoded
                except (UnicodeDecodeError, ValueError):
                    self._send_json(400, _err("Invalid JSON body"))
                    return
            parsed = urlparse(self.path)
            try:
                status, body = dispatch_compat_request("POST", parsed.path, self._query_dict(), payload)
            except Exception as exc:  # noqa: BLE001
                status, body = 500, _err(str(exc))
            self._send_json(status, body)

    return _HubstudioBridgeHandler


class HubstudioBridgeManager:
    """Manages the optional 127.0.0.1:<port> Hubstudio compatibility listener."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._server: _ReusableLoopbackHTTPServer | None = None
        self._thread: Thread | None = None
        self._port: int | None = None
        self._last_error: str = ""

    def start(self, port: int = DEFAULT_BRIDGE_PORT) -> dict[str, Any]:
        if int(port) == int(config.PORT):
            self._last_error = f"端口 {port} 与 Moltskin 主端口冲突"
            raise ValueError(self._last_error)
        bb_st = bitbrowser_compat.bridge.status()
        if bb_st.get("running") and int(bb_st.get("port") or 0) == int(port):
            self._last_error = f"端口 {port} 已被 BitBrowser 兼容端口占用"
            raise ValueError(self._last_error)
        ap_st = adspower_compat.bridge.status()
        if ap_st.get("running") and int(ap_st.get("port") or 0) == int(port):
            self._last_error = f"端口 {port} 已被 AdsPower 兼容端口占用"
            raise ValueError(self._last_error)
        with self._lock:
            if self._server is not None and self._port == port:
                return self._status_locked()
            self._stop_locked()
            try:
                srv = _ReusableLoopbackHTTPServer(("127.0.0.1", int(port)), _make_bridge_handler(int(port)))
                actual_port = int(srv.server_address[1])
                srv.RequestHandlerClass = _make_bridge_handler(actual_port)
            except OSError as exc:
                self._last_error = f"无法监听 127.0.0.1:{port}：{exc}"
                raise ValueError(self._last_error) from exc
            t = Thread(target=srv.serve_forever, name=f"moltskin-hubstudio-bridge-{actual_port}", daemon=True)
            t.start()
            self._server = srv
            self._thread = t
            self._port = actual_port
            self._last_error = ""
            return self._status_locked()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_locked()
            return self._status_locked()

    def _stop_locked(self) -> None:
        srv = self._server
        thr = self._thread
        self._server = None
        self._thread = None
        self._port = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                srv.server_close()
            except Exception:  # noqa: BLE001
                pass
        if thr is not None and thr.is_alive():
            thr.join(timeout=2.0)

    def sync_from_db(self) -> dict[str, Any]:
        cfg = load_bridge_config()
        if cfg["enabled"]:
            try:
                return self.start(cfg["port"])
            except ValueError:
                return self.status()
        return self.stop()

    def _status_locked(self) -> dict[str, Any]:
        cfg = load_bridge_config()
        running = self._server is not None and self._thread is not None and self._thread.is_alive()
        port = self._port if running else cfg["port"]
        return {
            "enabled": bool(cfg["enabled"]),
            "running": running,
            "host": "127.0.0.1",
            "port": port,
            "bridge_url": f"http://127.0.0.1:{port}",
            "auth_compat_base": "/api/v1/compat/hubstudio",
            "last_error": self._last_error,
            "endpoints": [
                "/status",
                "/api/v1/health",
                "/api/v1/env/create",
                "/api/v1/env/list",
                "/api/v1/env/detail",
                "/api/v1/env/update",
                "/api/v1/env/del",
                "/api/v1/browser/start",
                "/api/v1/browser/stop",
                "/api/v1/browser/stop-all",
                "/api/v1/browser/all-browser-status",
                "/api/v1/group/list",
                "/api/v1/group/create",
            ],
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_locked()


bridge = HubstudioBridgeManager()

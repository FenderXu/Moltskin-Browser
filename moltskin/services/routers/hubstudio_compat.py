"""Hubstudio Local API compatibility routes & opt-in 127.0.0.1:6873 bridge config."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, HTTPException, Request

from ..core import db, hubstudio_compat, security

router = APIRouter(tags=["compat-hubstudio"])


def _allowed_profiles(request: Request) -> frozenset[str] | None:
    auth = getattr(request.state, "auth", None)
    allowed = security.allowed_profile_ids_for_auth(auth)
    agent_hdr = request.headers.get("x-moltskin-agent", "").strip()
    if security.is_external_ai_caller(auth, agent_hdr):
        blocked = security.blocked_ai_profile_ids()
        if blocked:
            if allowed is not None:
                return allowed - blocked
            with db.session() as conn:
                all_ids = {str(r["id"]) for r in conn.execute("SELECT id FROM profiles").fetchall()}
            return frozenset(all_ids - blocked)
    return allowed


def _run_compat(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except hubstudio_compat.ProfileACLDeniedError as exc:
        raise HTTPException(
            403,
            detail={
                "code": "PROFILE_ACL_DENIED",
                "message": str(exc),
                "required_scope": "profile-acl",
            },
        ) from exc


@router.get("/api/v1/compat/hubstudio/status")
def hubstudio_compat_status():
    """查看 Hubstudio 兼容模式配置与本地兼容端口（127.0.0.1:6873）运行状态。"""
    return {"data": hubstudio_compat.bridge.status()}


@router.put("/api/v1/compat/hubstudio/config")
def update_hubstudio_compat_config(payload: dict[str, Any] = Body(default_factory=dict)):
    """开启或关闭本地回环 Hubstudio 兼容端口（严格绑定 127.0.0.1，默认关闭）。"""
    current = hubstudio_compat.load_bridge_config()
    enabled = bool(payload.get("enabled", current["enabled"]))
    try:
        port = int(payload.get("port", current["port"]))
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, detail={"code": "INVALID_PORT", "message": "端口必须是有效整数"}) from exc

    if not (1024 <= port <= 65535):
        raise HTTPException(422, detail={"code": "INVALID_PORT", "message": "兼容端口必须在 1024-65535 之间"})

    try:
        if enabled:
            hubstudio_compat.bridge.start(port)
        else:
            hubstudio_compat.bridge.stop()
        hubstudio_compat.save_bridge_config(enabled, port)
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "BRIDGE_BIND_FAILED", "message": str(exc)}) from exc

    db.log("compat.hubstudio.config", None, {"enabled": enabled, "port": port})
    return {"data": hubstudio_compat.bridge.status()}


@router.get("/api/v1/compat/hubstudio/api/v1/health")
def compat_hs_health():
    return hubstudio_compat.op_status()


@router.post("/api/v1/compat/hubstudio/api/v1/env/create")
def compat_hs_env_create(payload: dict[str, Any] | None = Body(default=None)):
    return hubstudio_compat.op_env_create(payload)


@router.get("/api/v1/compat/hubstudio/api/v1/env/list")
@router.post("/api/v1/compat/hubstudio/api/v1/env/list")
def compat_hs_env_list(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    merged = {**dict(request.query_params), **(payload if isinstance(payload, dict) else {})}
    return _run_compat(hubstudio_compat.op_env_list, merged, allowed_profile_ids=_allowed_profiles(request))


@router.get("/api/v1/compat/hubstudio/api/v1/env/detail")
@router.post("/api/v1/compat/hubstudio/api/v1/env/detail")
def compat_hs_env_detail(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    merged = {**dict(request.query_params), **(payload if isinstance(payload, dict) else {})}
    return _run_compat(hubstudio_compat.op_env_detail, merged, allowed_profile_ids=_allowed_profiles(request))


@router.post("/api/v1/compat/hubstudio/api/v1/env/update")
def compat_hs_env_update(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    return _run_compat(hubstudio_compat.op_env_update, payload, allowed_profile_ids=_allowed_profiles(request))


@router.post("/api/v1/compat/hubstudio/api/v1/env/del")
@router.post("/api/v1/compat/hubstudio/api/v1/env/delete")
def compat_hs_env_delete(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    return _run_compat(hubstudio_compat.op_env_delete, payload, allowed_profile_ids=_allowed_profiles(request))


@router.get("/api/v1/compat/hubstudio/api/v1/browser/start")
@router.post("/api/v1/compat/hubstudio/api/v1/browser/start")
def compat_hs_browser_start(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    merged = {**dict(request.query_params), **(payload if isinstance(payload, dict) else {})}
    return _run_compat(hubstudio_compat.op_browser_start, merged, allowed_profile_ids=_allowed_profiles(request))


@router.get("/api/v1/compat/hubstudio/api/v1/browser/stop")
@router.post("/api/v1/compat/hubstudio/api/v1/browser/stop")
def compat_hs_browser_stop(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    merged = {**dict(request.query_params), **(payload if isinstance(payload, dict) else {})}
    return _run_compat(hubstudio_compat.op_browser_stop, merged, allowed_profile_ids=_allowed_profiles(request))


@router.get("/api/v1/compat/hubstudio/api/v1/browser/stop-all")
@router.post("/api/v1/compat/hubstudio/api/v1/browser/stop-all")
def compat_hs_browser_stop_all(request: Request):
    return _run_compat(hubstudio_compat.op_browser_stop_all, allowed_profile_ids=_allowed_profiles(request))


@router.get("/api/v1/compat/hubstudio/api/v1/browser/all-browser-status")
@router.post("/api/v1/compat/hubstudio/api/v1/browser/all-browser-status")
def compat_hs_browser_all_status(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    merged = {**dict(request.query_params), **(payload if isinstance(payload, dict) else {})}
    return _run_compat(hubstudio_compat.op_browser_all_status, merged, allowed_profile_ids=_allowed_profiles(request))


@router.get("/api/v1/compat/hubstudio/api/v1/group/list")
@router.post("/api/v1/compat/hubstudio/api/v1/group/list")
def compat_hs_group_list(request: Request, payload: dict[str, Any] | None = Body(default=None)):
    merged = {**dict(request.query_params), **(payload if isinstance(payload, dict) else {})}
    return hubstudio_compat.op_group_list(merged)


@router.post("/api/v1/compat/hubstudio/api/v1/group/create")
def compat_hs_group_create(payload: dict[str, Any] | None = Body(default=None)):
    return hubstudio_compat.op_group_create(payload)

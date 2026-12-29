"""Daily check-in and live points summary for Loomy accounts.

The official desktop client reaches a separate "workspace" service for points
rewards (distinct from ``loomyad.xunfei.cn/api/v1`` used by the model gateway):

    GET  https://loomy.xunfei.cn/api/workspace/auth/points-summary
         → {success, data: {permanent, daily, dailyCheckIn:
            {status, amount, businessDate, resetsAt}}}

    POST https://loomy.xunfei.cn/api/workspace/points/daily-check-in
         body {businessDate: "YYYY-MM-DD"}  (Asia/Shanghai business day)
         → {success, data: {dailyCheckIn: {...}}}

The session token is the same one used for the model gateway.  ``businessDate``
is the Asia/Shanghai calendar date, matching the client's ``businessDateNow``.
"""

from __future__ import annotations

import datetime
import json
from typing import Any, Dict, Optional

from .httpc import request

__all__ = [
    "CheckinError",
    "business_date_now",
    "daily_checkin",
    "points_summary",
    "checkin_account",
]


class CheckinError(RuntimeError):
    """Business or transport failure from the workspace points service."""


def business_date_now() -> str:
    tz = datetime.timezone(datetime.timedelta(hours=8))
    return datetime.datetime.now(tz).strftime("%Y-%m-%d")


def _base(cfg) -> str:
    return str(cfg.get("workspace_base") or "https://loomy.xunfei.cn").rstrip("/")


def _headers(session: str, cfg) -> Dict[str, str]:
    return {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "token": session,
        "Origin": _base(cfg),
    }


def _call(session: str, cfg, suffix: str, payload: Optional[Dict[str, Any]] = None,
          method: str = "GET") -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    try:
        status, _headers_out, raw = request(
            _base(cfg) + "/api/workspace/" + suffix.lstrip("/"),
            method=method, headers=_headers(session, cfg), body=body,
            timeout=float(cfg.get("checkin_timeout") or 25),
            proxy=str(cfg.get("proxy") or ""),
        )
    except Exception as exc:                            # noqa: BLE001
        raise CheckinError(f"{suffix} 请求失败：{exc}") from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:                            # noqa: BLE001
        raise CheckinError(f"{suffix} 响应不是 JSON（HTTP {status}）") from exc

    if status != 200 or parsed.get("success") is not True:
        raise CheckinError(f"{suffix} 失败（HTTP {status}）："
                           f"{parsed.get('message') or parsed.get('code') or '未知错误'}")
    data = parsed.get("data")
    return data if isinstance(data, dict) else {}


def points_summary(session: str, cfg) -> Dict[str, Any]:
    """Return ``{permanent, daily, available, daily_checkin}`` (never raises silently)."""
    data = _call(session, cfg, "auth/points-summary")
    permanent = data.get("permanent")
    daily = data.get("daily")
    available = None
    if isinstance(permanent, (int, float)) and isinstance(daily, (int, float)):
        available = int(permanent) + int(daily)
    return {
        "balance": int(permanent) if isinstance(permanent, (int, float)) else None,
        "daily_balance": int(daily) if isinstance(daily, (int, float)) else None,
        "available": available,
        "daily_checkin": dict(data.get("dailyCheckIn") or {}),
    }


def daily_checkin(session: str, cfg, business_date: Optional[str] = None) -> Dict[str, Any]:
    """Claim today's daily check-in reward once (idempotent on the server)."""
    bd = business_date or business_date_now()
    data = _call(session, cfg, "points/daily-check-in", {"businessDate": bd}, method="POST")
    card = dict(data.get("dailyCheckIn") or {})
    return {
        "status": str(card.get("status") or ""),
        "amount": int(card.get("amount") or 0),
        "business_date": str(card.get("businessDate") or bd),
        "claimed": card.get("status") == "claimed",
    }


def checkin_account(pool, account, *, force: bool = False, log=None) -> Dict[str, Any]:
    """Refresh live points and auto-claim today's check-in for one account.

    Never raises for business/network failures — returns a result dict so the
    gateway keeper, CLI and local setup page all degrade gracefully.
    """
    emit = log or (lambda _msg: None)
    result: Dict[str, Any] = {"name": account.name, "ok": False, "claimed": False,
                              "amount": 0, "status": ""}
    if not account.session:
        result["error"] = "没有可用登录态"
        return result
    try:
        summary = points_summary(account.session, pool.cfg)
    except CheckinError as exc:
        result["error"] = str(exc)
        return result

    result.update({
        "ok": True,
        "balance": summary["balance"],
        "daily_balance": summary["daily_balance"],
        "available": summary["available"],
        "daily_checkin": summary["daily_checkin"],
        "status": str(summary["daily_checkin"].get("status") or ""),
    })
    card = summary["daily_checkin"]
    today = business_date_now()
    should_claim = (
        card.get("status") == "available"
        and (not card.get("businessDate") or card.get("businessDate") <= today)
    )
    if force or should_claim:
        try:
            claimed = daily_checkin(account.session, pool.cfg, today)
            result.update({
                "claimed": claimed["claimed"],
                "amount": claimed["amount"],
                "status": claimed["status"],
                "daily_checkin": {**card, **claimed, "businessDate": claimed["business_date"]},
            })
            if claimed["claimed"]:
                emit(f"[签到] {account.name} 已领取每日签到 +{claimed['amount']} 积分")
            # Re-read summary so the returned balance reflects the reward.
            summary = points_summary(account.session, pool.cfg)
            result.update({
                "balance": summary["balance"],
                "daily_balance": summary["daily_balance"],
                "available": summary["available"],
                "daily_checkin": summary["daily_checkin"],
                "status": str(summary["daily_checkin"].get("status") or ""),
            })
        except CheckinError as exc:
            result["claim_error"] = str(exc)
            emit(f"[签到] {account.name} 签到失败：{exc}")

    account.balance = result.get("balance")
    account.daily_balance = result.get("daily_balance")
    account.available = result.get("available")
    account.daily_checkin_status = result.get("status") or ""
    account.daily_checkin_date = str(result.get("daily_checkin", {}).get("businessDate") or "")
    if result.get("balance") is not None:
        import time
        account.quota_updated_at = int(time.time())
    return result

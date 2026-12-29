#!/usr/bin/env python3
"""Local-only setup page for loomy2api (M1 validation).

Credentials go from the user's browser directly to this process on 127.0.0.1,
then to the official iFlytek endpoints. They are never echoed to stdout, never
written to logs, and never passed through shell arguments.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from loomy2api import constants as C
from loomy2api.account import AccountClient, AccountError, new_identity
from loomy2api.checkin import business_date_now, checkin_account, points_summary, CheckinError
from loomy2api.config import load_config
from loomy2api.crypto import rsa_encrypt
from loomy2api.onboarding import claim_for_account
from loomy2api.pool import AccountPool, PoolError
from loomy2api.server import Logger
import service as service_ctl

PORT = 17891
CFG = load_config()
GW_PORT = int(CFG.get("port") or 17890)
GW_BASE = f"http://127.0.0.1:{GW_PORT}"
WB_MODELS_JSON = Path.home() / ".workbuddy" / "models.json"
WB_API_KEY = "sk-loomy"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PENDING_SMS: dict[str, dict] = {}
PENDING_REG: dict[str, dict] = {}
PENDING_PWD: dict[str, dict] = {}
SMS_COOLDOWN_SECONDS = 60.0
SMS_SENT_AT: dict[str, float] = {}


def _sms_guard(phone: str) -> None:
    now = time.time()
    left = SMS_SENT_AT.get(phone, 0.0) + SMS_COOLDOWN_SECONDS - now
    if left > 0:
        raise ValueError(f"验证码发送过于频繁，请 {int(left) + 1} 秒后再试")
    SMS_SENT_AT[phone] = now
PHONE_RE = re.compile(r"^1\d{10}$")
PWD_RE = re.compile(r"^.{6,32}$")
MAX_BODY = 8192
STATUS_TTL = 120.0
STATUS_LOCK = threading.Lock()
STATUS_CACHE: dict = {"ts": 0.0, "sig": "", "data": None}
LAST_SYNC_AT = 0.0


def make_pool() -> AccountPool:
    return AccountPool(CFG, logger=Logger(CFG.path("log_dir", "logs")))


def gw_request(path: str, body: dict | None = None, timeout: float = 8):
    data = json.dumps(body or {}).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(
        GW_BASE + path, data=data, headers=headers,
        method="POST" if data is not None else "GET",
    )
    with OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def reload_gateway() -> bool:
    try:
        gw_request("/v1/admin/accounts/reload", {}, timeout=5)
        return True
    except Exception:
        return False


def lock_accounts_file() -> None:
    path = CFG.path("accounts_file", "accounts.json")
    if path.exists():
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def auto_name(pool: AccountPool, phone: str) -> str:
    """Identify the account purely by phone number; reuse existing name if present."""
    for acc in pool.accounts:
        if acc.loginid == phone or acc.name == phone:
            return acc.name
    return phone


def masked_name(name: str) -> str:
    return f"{name[:3]}****{name[-4:]}" if PHONE_RE.match(name) else name


def account_summary(acc) -> dict:
    days = round(acc.days_left, 1) if acc.days_left is not None else None
    if not acc.enabled:
        status = "已禁用"
    elif acc.in_cooldown:
        status = "冷却中"
    elif acc.rate_limited:
        status = "限流退避"
    elif not acc.session_valid:
        status = "无登录态"
    else:
        status = "正常"
    return {
        "name": acc.name,
        "label": masked_name(acc.name),
        "enabled": bool(acc.enabled),
        "status": status,
        "days_left": days,
        "available": acc.available,
        "balance": acc.balance,
        "daily_balance": acc.daily_balance,
        "quota_updated_at": acc.quota_updated_at,
        "daily_checkin_status": acc.daily_checkin_status,
        "daily_checkin_date": acc.daily_checkin_date,
        "daily_checkin_amount": acc.daily_checkin_amount,
        "daily_checkin_error": acc.daily_checkin_error,
        "daily_checkin": ({"status": acc.daily_checkin_status,
                           "businessDate": acc.daily_checkin_date,
                           "amount": acc.daily_checkin_amount}
                          if acc.daily_checkin_status else {}),
        "has_password": bool(acc.password),
    }


def save_logged_in(pool: AccountPool, name: str, phone: str, password: str,
                   identity: dict, got: dict) -> dict:
    acc = pool.get(name)
    if acc is None:
        acc = pool.add_account(name, loginid=phone, password=password, identity=identity)
    else:
        pool.update_account(name, loginid=phone, password=password or None)
        acc.identity = dict(identity)
        acc.enabled = True
    acc.session = got["session"]
    acc.userid = got.get("userid", "")
    acc.obtained_at = int(time.time())
    acc.expire_at = acc.obtained_at + C.SESSION_EXPIRE_SECONDS
    pool.refresh_quota(acc)
    pool.save(force=True)
    lock_accounts_file()
    reloaded = reload_gateway()
    return {"account": account_summary(acc), "gateway_reloaded": reloaded}


def api_password(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    password = str(body.get("password") or "")
    if not PHONE_RE.match(phone):
        raise ValueError("请输入 11 位中国大陆手机号")
    if not password:
        raise ValueError("请输入密码（需先在讯飞账号中心设置）")
    pool = make_pool()
    name = auto_name(pool, phone)
    existing = pool.get(name)
    identity = existing.identity if (existing and existing.identity) else new_identity(CFG.get("identity_mode", "per_account"))
    client = AccountClient(CFG)
    got = client.login_by_password(phone, password, identity)
    result = save_logged_in(pool, name, phone, password, identity, got)
    return {"ok": True, "mode": "password", **result}


def api_sms(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    if not PHONE_RE.match(phone):
        raise ValueError("请输入 11 位中国大陆手机号")
    _sms_guard(phone)
    identity = new_identity(CFG.get("identity_mode", "per_account"))
    client = AccountClient(CFG)
    payload = client.send_sms_code(phone, identity)
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    msgid = str((data or {}).get("msgid") or payload.get("msgid") or "")
    if not msgid:
        raise RuntimeError("上游未返回 msgid，请重试")
    PENDING_SMS[phone] = {"msgid": msgid, "identity": identity, "ts": time.time()}
    return {"ok": True, "phone": phone, "message": "验证码已下发，请在 5 分钟内填写"}


def api_verify(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    code = str(body.get("code") or "").strip()
    if not PHONE_RE.match(phone):
        raise ValueError("请输入 11 位中国大陆手机号")
    if not re.match(r"^\d{4,8}$", code):
        raise ValueError("请输入短信里的数字验证码")
    pending = PENDING_SMS.get(phone)
    if not pending or time.time() - pending["ts"] > 600:
        raise ValueError("验证码会话已过期，请重新点「发送验证码」")
    client = AccountClient(CFG)
    got = client.login_by_sms(phone, code, pending["msgid"], pending["identity"])
    pool = make_pool()
    name = auto_name(pool, phone)
    result = save_logged_in(pool, name, phone, "", pending["identity"], got)
    PENDING_SMS.pop(phone, None)
    return {"ok": True, "mode": "sms", **result}


def _pending(store: dict, phone: str) -> dict:
    item = store.get(phone)
    if not item or time.time() - item["ts"] > 600:
        raise ValueError("验证码会话已过期，请重新点「发送验证码」")
    return item


def _check_phone_code(phone: str, code: str):
    if not PHONE_RE.match(phone):
        raise ValueError("请输入 11 位中国大陆手机号")
    if not re.match(r"^\d{4,8}$", code):
        raise ValueError("请输入短信里的数字验证码")


def _acct_call(client, path: str, identity: dict, param: dict) -> dict:
    """Account-service call with the standard ``{base, param}`` envelope.

    ``AccountClient.call`` posts the JSON body verbatim — the envelope that the
    official web client adds in its HTTP wrapper must be supplied by us,
    otherwise the upstream rejects the request with 「参数不合法」.
    """
    return client.call(path, {"base": client._base(identity), "param": param},
                       identity=identity)


def api_register_send(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    if not PHONE_RE.match(phone):
        raise ValueError("请输入 11 位中国大陆手机号")
    _sms_guard(phone)
    identity = new_identity(CFG.get("identity_mode", "per_account"))
    client = AccountClient(CFG)
    payload = _acct_call(client, "/register/phone/sendMsgCode", identity,
                         {"ccode": "86", "phone": phone, "expire": 300})
    msgid = str(((payload.get("data") if isinstance(payload.get("data"), dict) else payload) or {}).get("msgid") or "")
    if not msgid:
        raise RuntimeError("上游未返回 msgid，请重试")
    PENDING_REG[phone] = {"msgid": msgid, "identity": identity, "ts": time.time()}
    return {"ok": True, "message": "注册验证码已下发，请在 5 分钟内填写"}


def api_register_submit(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    code = str(body.get("code") or "").strip()
    password = str(body.get("password") or "")
    _check_phone_code(phone, code)
    if not PWD_RE.match(password):
        raise ValueError("密码长度需为 6~32 位")
    pending = _pending(PENDING_REG, phone)
    client = AccountClient(CFG)
    checked = _acct_call(client, "/register/phone/checkCode", pending["identity"],
                         {"msgid": pending["msgid"], "mcode": code, "phone": phone})
    data = checked.get("data") if isinstance(checked.get("data"), dict) else checked
    pukey, rcode = str((data or {}).get("pukey") or ""), str((data or {}).get("rcode") or "")
    if not pukey or not rcode:
        raise RuntimeError("验证码校验未返回加密参数，请重新获取验证码")
    _acct_call(client, "/register/phone/submit", pending["identity"],
               {"phone": phone, "rcode": rcode, "password": rsa_encrypt(pukey, password)})
    got = client.login_by_password(phone, password, pending["identity"])
    pool = make_pool()
    name = auto_name(pool, phone)
    result = save_logged_in(pool, name, phone, password, pending["identity"], got)
    PENDING_REG.pop(phone, None)
    bonus = 0
    try:
        acc = pool.get(name)
        if acc is not None:
            claim = claim_for_account(pool, acc, log=lambda *a: None)
            bonus = int(claim.get("claimed_points") or 0)
            pool.save(force=True)
            result["gateway_reloaded"] = reload_gateway()
    except Exception:
        pass
    return {"ok": True, "mode": "register", "bonus_points": bonus, **result}


def api_setpwd_send(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    if not PHONE_RE.match(phone):
        raise ValueError("请输入 11 位中国大陆手机号")
    _sms_guard(phone)
    identity = new_identity(CFG.get("identity_mode", "per_account"))
    client = AccountClient(CFG)
    payload = _acct_call(client, "/userinfo/findPwdV2/sendMsgCode", identity,
                         {"ccode": "86", "phone": phone, "expire": 300})
    msgid = str(((payload.get("data") if isinstance(payload.get("data"), dict) else payload) or {}).get("msgid") or "")
    if not msgid:
        raise RuntimeError("上游未返回 msgid，请重试")
    PENDING_PWD[phone] = {"msgid": msgid, "identity": identity, "ts": time.time()}
    return {"ok": True, "message": "设密验证码已下发，请在 5 分钟内填写"}


def api_setpwd_submit(body: dict) -> dict:
    phone = str(body.get("phone") or "").strip()
    code = str(body.get("code") or "").strip()
    password = str(body.get("password") or "")
    _check_phone_code(phone, code)
    if not PWD_RE.match(password):
        raise ValueError("密码长度需为 6~32 位")
    pending = _pending(PENDING_PWD, phone)
    client = AccountClient(CFG)
    checked = _acct_call(client, "/userinfo/findPwdV2/checkCode", pending["identity"],
                         {"msgid": pending["msgid"], "mcode": code, "phone": phone})
    data = checked.get("data") if isinstance(checked.get("data"), dict) else checked
    pukey, rcode = str((data or {}).get("pukey") or ""), str((data or {}).get("rcode") or "")
    if not pukey or not rcode:
        raise RuntimeError("验证码校验未返回加密参数，请重新获取验证码")
    _acct_call(client, "/userinfo/findPwdV2/submitPwd", pending["identity"],
               {"rcode": rcode, "password": rsa_encrypt(pukey, password)})
    pool = make_pool()
    name = auto_name(pool, phone)
    acc = pool.get(name)
    if acc is None:
        acc = pool.add_account(name, loginid=phone, password=password, identity=pending["identity"])
    else:
        pool.update_account(acc.name, password=password)
        acc.identity = dict(pending["identity"])
    pool.ensure_session(acc, force=True)
    pool.refresh_quota(acc)
    pool.save(force=True)
    lock_accounts_file()
    reloaded = reload_gateway()
    PENDING_PWD.pop(phone, None)
    return {"ok": True, "mode": "setpwd", "account": account_summary(acc), "gateway_reloaded": reloaded}


def _cfg_value(key: str, default=None):
    cfg_path = ROOT / "config.json"
    if cfg_path.exists():
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8") or "{}")
            if isinstance(raw, dict) and key in raw:
                CFG[key] = raw[key]
                return raw[key]
        except Exception:
            pass
    return CFG.get(key, default)


def _auto_checkin() -> bool:
    val = _cfg_value("auto_checkin", True)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def _config_sig() -> str:
    parts = []
    for path in (CFG.path("accounts_file", "accounts.json"), ROOT / "config.json"):
        try:
            parts.append(str(path.stat().st_mtime_ns))
        except OSError:
            parts.append("0")
    return "|".join(parts)


def sync_live_accounts(*, force: bool = False, checkin: bool = False,
                       force_claim: bool = False) -> list:
    """Refresh real-time points (and optionally daily check-in) for all accounts.

    Results are cached briefly so the 20s UI auto-refresh does not hammer the
    upstream; any login / switch / check-in call invalidates or forces a pass.
    """
    global LAST_SYNC_AT
    sig = _config_sig()
    now = time.time()
    with STATUS_LOCK:
        if (not force and STATUS_CACHE["data"] is not None
                and STATUS_CACHE["sig"] == sig and now - STATUS_CACHE["ts"] < STATUS_TTL):
            return STATUS_CACHE["data"]
        pool = make_pool()
        want_checkin = checkin or _auto_checkin()
        changed = False
        for acc in pool.accounts:
            if not (acc.enabled and acc.session_valid):
                continue
            try:
                if want_checkin:
                    res = checkin_account(pool, acc, force=force_claim,
                                          log=lambda *a: None)
                    if not res.get("ok"):
                        pool.refresh_quota(acc)
                else:
                    info = points_summary(acc.session, pool.cfg)
                    acc.balance = info["balance"]
                    acc.daily_balance = info["daily_balance"]
                    acc.available = info["available"]
                    acc.daily_checkin_status = str(info["daily_checkin"].get("status") or "")
                    acc.daily_checkin_date = str(info["daily_checkin"].get("businessDate") or "")
                    acc.daily_checkin_amount = int(info["daily_checkin"].get("amount") or 0)
                    if acc.daily_checkin_status != "available":
                        acc.daily_checkin_error = ""
                    if info["balance"] is not None:
                        acc.quota_updated_at = int(time.time())
                changed = True
            except CheckinError:
                pool.refresh_quota(acc)
                changed = True
            except Exception:
                pass
        if changed:
            pool.save(force=True)
            lock_accounts_file()
        accounts = [account_summary(a) for a in pool.accounts]
        LAST_SYNC_AT = time.time()
        STATUS_CACHE.update({"ts": LAST_SYNC_AT, "sig": sig, "data": accounts})
        return accounts


def api_status() -> dict:
    try:
        health = gw_request("/health", timeout=3)
        models = [m.get("id") for m in gw_request("/v1/models", timeout=3).get("data", [])]
        gateway_ok = True
    except Exception:
        health = {}
        models = []
        gateway_ok = False
    accounts = sync_live_accounts()
    return {
        "ok": True,
        "gateway_ok": gateway_ok,
        "gateway_url": GW_BASE,
        "health_status": health.get("status", "offline"),
        "strategy": health.get("strategy") or _cfg_value("strategy", "balance") or "balance",
        "auto_checkin": _auto_checkin(),
        "business_date": business_date_now(),
        "synced_at": LAST_SYNC_AT,
        "accounts": accounts,
        "models": models,
        "service": service_ctl.status(),
    }


def api_service_gateway(body: dict) -> dict:
    action = str(body.get("action") or "").strip().lower()
    if action == "start":
        res = service_ctl.start_gateway()
    elif action == "stop":
        res = service_ctl.stop_gateway()
    elif action == "restart":
        res = service_ctl.restart_gateway()
    else:
        raise ValueError("action 只支持 start / stop / restart")
    STATUS_CACHE["ts"] = 0.0
    return {"ok": bool(res.get("ok")), "action": action, "result": res,
            "service": service_ctl.status()}


def api_service_stop_all(body: dict | None = None) -> dict:
    # Respond first, then stop gateway + this page. The service is detached,
    # so it will not come back by itself — restart with `python3 service.py start`.
    threading.Timer(0.6, lambda: service_ctl.stop_all()).start()
    return {"ok": True, "stopping": True}


def api_checkin(body: dict) -> dict:
    accounts = sync_live_accounts(force=True, checkin=True, force_claim=True)
    claimed = sum(1 for a in accounts
                  if a.get("daily_checkin_status") == "claimed"
                  and a.get("daily_checkin_date") == business_date_now())
    amount = sum(a.get("daily_balance") or 0 for a in accounts
                 if a.get("daily_checkin_status") == "claimed"
                 and a.get("daily_checkin_date") == business_date_now())
    rejected = [
        {"name": a.get("name"), "label": a.get("label") or a.get("name"),
         "message": a.get("daily_checkin_error")}
        for a in accounts
        if a.get("daily_checkin_error")
        and a.get("daily_checkin_status") == "available"
    ]
    return {
        "ok": True,
        "claimed_today": claimed,
        "daily_points": amount,
        "rejected": rejected,
        "accounts": accounts,
        "business_date": business_date_now(),
    }


def api_quota_refresh(body: dict | None = None) -> dict:
    accounts = sync_live_accounts(force=True, checkin=False)
    return {"ok": True, "accounts": accounts, "synced_at": LAST_SYNC_AT}


def api_checkin_toggle(body: dict) -> dict:
    enabled = bool(body.get("enabled", True))
    _persist_config(auto_checkin=enabled)
    STATUS_CACHE["ts"] = 0.0
    return {"ok": True, "auto_checkin": enabled}


def api_chat(body: dict) -> dict:
    model = str(body.get("model") or CFG.get("default_model") or C.DEFAULT_MODEL)
    started = time.time()
    answer = gw_request("/v1/chat/completions", {
        "model": model,
        "messages": [{"role": "user", "content": "请只回复四个字：M1通过"}],
        "stream": False,
    }, timeout=90)
    content = ((answer.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    return {
        "ok": True,
        "model": model,
        "content": content,
        "usage": answer.get("usage"),
        "latency": round(time.time() - started, 2),
    }


def _is_loomy_entry(entry: object) -> bool:
    return (isinstance(entry, dict)
            and str(entry.get("url") or "").strip().rstrip("/").startswith(GW_BASE))


def _read_wb_models() -> list:
    if not WB_MODELS_JSON.exists():
        return []
    raw = json.loads(WB_MODELS_JSON.read_text(encoding="utf-8") or "[]")
    if isinstance(raw, dict):
        raw = raw.get("models") or []
    return [e for e in (raw or []) if isinstance(e, dict)]


def _write_wb_models(entries: list) -> None:
    """Write in place so WorkBuddy's fs.watch on models.json keeps firing."""
    WB_MODELS_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(WB_MODELS_JSON, "w", encoding="utf-8") as f:
        f.write(json.dumps(entries, ensure_ascii=False, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())


def api_workbuddy_status() -> dict:
    entries = _read_wb_models()
    installed = [str(e.get("id") or "") for e in entries if _is_loomy_entry(e)]
    return {"ok": True, "path": str(WB_MODELS_JSON), "installed": installed,
            "total_custom": len(entries)}


def api_workbuddy_apply(body: dict) -> dict:
    chosen = body.get("models")
    if not isinstance(chosen, list) or not chosen:
        raise ValueError("请至少勾选一个模型")
    api_key = str(body.get("apiKey") or WB_API_KEY).strip() or WB_API_KEY
    available = [str(m.get("id") or "") for m in gw_request("/v1/models", timeout=3).get("data", [])]
    valid = [m for m in chosen if isinstance(m, str) and m in available]
    if not valid:
        raise ValueError("所选模型不在当前网关列表中，请刷新页面")
    kept = [e for e in _read_wb_models() if not _is_loomy_entry(e)]
    entries = kept + [{
        "id": mid,
        "name": f"Loomy · {mid}",
        "vendor": "Custom",
        "url": GW_BASE + "/v1",
        "apiKey": api_key,
        "supportsToolCall": True,
        "supportsImages": False,
        "supportsReasoning": False,
    } for mid in valid]
    _write_wb_models(entries)
    return {"ok": True, "count": len(valid), "installed": valid,
            "path": str(WB_MODELS_JSON), "total_custom": len(entries)}


def api_workbuddy_remove(body: dict | None = None) -> dict:
    entries = _read_wb_models()
    kept = [e for e in entries if not _is_loomy_entry(e)]
    removed = len(entries) - len(kept)
    _write_wb_models(kept)
    return {"ok": True, "removed": removed}


def _persist_config(**updates) -> None:
    cfg_path = ROOT / "config.json"
    cfg = {}
    if cfg_path.exists():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8") or "{}")
        except Exception:
            cfg = {}
    if not isinstance(cfg, dict):
        cfg = {}
    cfg.update(updates)
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    CFG.update(updates)
    STATUS_CACHE["ts"] = 0.0


def _persist_strategy(strategy: str) -> None:
    _persist_config(strategy=strategy)


def api_accounts_switch(body: dict) -> dict:
    mode = str(body.get("mode") or "auto").strip().lower()
    strategy = str(body.get("strategy") or "balance").strip().lower()
    if mode not in ("auto", "manual"):
        raise ValueError("模式只支持 auto / manual")
    if strategy not in ("balance", "round_robin", "lru"):
        raise ValueError("自动策略只支持 balance / round_robin / lru")
    selected = set(body.get("selected") or [])
    pool = make_pool()
    if not pool.accounts:
        raise ValueError("账号池为空，请先登录至少一个账号")
    if mode == "manual" and not (selected & {a.name for a in pool.accounts}):
        raise ValueError("手动模式至少要启用一个账号")
    for acc in pool.accounts:
        acc.enabled = (acc.name in selected) if mode == "manual" else True
    active = sum(1 for a in pool.accounts if a.enabled)
    pool.save(force=True)
    lock_accounts_file()
    _persist_strategy(strategy)
    gw_request("/v1/admin/strategy", {"strategy": strategy}, timeout=5)
    reloaded = reload_gateway()
    return {"ok": True, "mode": mode, "strategy": strategy, "active": active,
            "total": len(pool.accounts), "gateway_reloaded": reloaded}


def api_accounts_remove(body: dict) -> dict:
    name = str(body.get("name") or "").strip()
    if not name:
        raise ValueError("缺少账号名")
    pool = make_pool()
    if not pool.remove_account(name):
        raise ValueError("没有这个账号")
    lock_accounts_file()
    reloaded = reload_gateway()
    return {"ok": True, "removed": masked_name(name), "gateway_reloaded": reloaded}


PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>loomy2workbuddy</title>
<style>
  :root { --bg:#f6f7fb; --card:#fff; --line:#e5e8f0; --ink:#1b2233; --muted:#6b748a;
          --accent:#2f6bff; --ok:#14875a; --err:#d13b4a; --soft:#eef3ff; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--ink);
         font:14px/1.6 -apple-system,BlinkMacSystemFont,"PingFang SC","Segoe UI",sans-serif; }
  .wrap { max-width:1080px; margin:0 auto; padding:32px 20px 56px; }
  header { display:flex; align-items:flex-start; justify-content:space-between; gap:16px; flex-wrap:wrap; margin-bottom:22px; }
  h1 { margin:0 0 4px; font-size:23px; letter-spacing:-.02em; }
  .sub { color:var(--muted); font-size:13px; }
  .badge { display:inline-flex; align-items:center; gap:6px; background:#e8f7ef; color:var(--ok);
           border:1px solid #c5ecd8; border-radius:999px; padding:6px 12px; font-size:12px; font-weight:600; }
  .badge::before { content:""; width:7px; height:7px; border-radius:50%; background:var(--ok); }
  .svc-bar { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .svc-pill { display:inline-flex; align-items:center; gap:6px; border:1px solid var(--line); background:#fff;
              border-radius:999px; padding:6px 12px; font-size:12px; font-weight:600; color:var(--muted); }
  .svc-dot { width:8px; height:8px; border-radius:50%; background:#b9c0d0; flex:0 0 auto; }
  .svc-pill.on { color:var(--ok); border-color:#c5ecd8; background:#e8f7ef; }
  .svc-pill.on .svc-dot { background:var(--ok); }
  .btn.ghost.danger { color:var(--err); border-color:#f0c4c9; }
  .toast { position:fixed; top:16px; left:50%; transform:translateX(-50%); z-index:99; display:none;
           padding:10px 16px; border-radius:10px; font-size:13px; font-weight:600; box-shadow:0 6px 24px rgba(27,34,51,.12); }
  .toast.show { display:block; }
  .toast.ok { background:#eaf8f1; color:#0f6a47; border:1px solid #c6ebd8; }
  .toast.err { background:#fdf0f1; color:#b12c3a; border:1px solid #f5ccd1; }
  .stopped { min-height:100vh; display:flex; flex-direction:column; align-items:center; justify-content:center;
             gap:12px; text-align:center; padding:24px; color:var(--ink); }
  .stopped h2 { margin:0; font-size:20px; }
  .stopped code { background:#eef1f8; padding:4px 8px; border-radius:6px; font-size:13px; }
  .grid { display:grid; grid-template-columns:1.05fr .95fr; gap:18px; align-items:start; }
  @media (max-width:820px) { .grid { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:20px 22px;
          box-shadow:0 2px 10px rgba(27,34,51,.03); }
  .card h2 { margin:0 0 4px; font-size:16px; }
  .card .hint { margin:0 0 16px; color:var(--muted); font-size:12.5px; }
  .tabs { display:flex; gap:4px; background:#f1f3f9; padding:4px; border-radius:10px; margin-bottom:18px; }
  .tabs button { flex:1; border:0; background:transparent; padding:8px 4px; border-radius:7px;
                 font-size:12px; font-weight:600; color:var(--muted); cursor:pointer; white-space:nowrap; }
  .tabs button.active { background:#fff; color:var(--ink); box-shadow:0 1px 4px rgba(0,0,0,.06); }
  label { display:block; font-size:12.5px; font-weight:600; margin:12px 0 6px; }
  input, select { width:100%; padding:10px 12px; border:1px solid var(--line); border-radius:9px;
                  font:inherit; color:var(--ink); background:#fff; outline:none; }
  input:focus, select:focus { border-color:var(--accent); box-shadow:0 0 0 3px rgba(47,107,255,.12); }
  .row { display:flex; gap:10px; }
  .row > * { flex:1; }
  .btn { border:0; border-radius:9px; padding:10px 16px; font:inherit; font-weight:600;
         cursor:pointer; background:var(--accent); color:#fff; transition:.15s; }
  .btn:hover { filter:brightness(.95); }
  .btn:disabled { opacity:.55; cursor:not-allowed; }
  .btn.secondary { background:#eef1f8; color:var(--ink); }
  .btn.ghost { background:transparent; color:var(--accent); border:1px solid #cddaff; padding:7px 10px; font-size:12px; }
  .actions { display:flex; gap:10px; margin-top:18px; flex-wrap:wrap; }
  .actions .btn { flex:1; min-width:140px; }
  .msg { margin-top:14px; padding:11px 13px; border-radius:9px; font-size:13px; display:none; white-space:pre-wrap; }
  .msg.show { display:block; }
  .msg.ok { background:#eaf8f1; color:#0f6a47; border:1px solid #c6ebd8; }
  .msg.err { background:#fdf0f1; color:#b12c3a; border:1px solid #f5ccd1; }
  .stat-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-bottom:16px; }
  .stat { background:#f8f9fd; border:1px solid var(--line); border-radius:10px; padding:10px 12px; }
  .stat .k { font-size:11px; color:var(--muted); }
  .stat .v { font-size:17px; font-weight:700; margin-top:2px; }
  .stat .subv { font-size:11px; color:var(--muted); font-weight:400; margin-top:1px; }
  .kv { display:flex; align-items:center; gap:8px; margin:8px 0; }
  .kv code { flex:1; background:#f5f7fc; border:1px solid var(--line); border-radius:7px;
             padding:7px 10px; font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace; overflow:auto; }
  ol { margin:12px 0 0; padding-left:20px; font-size:12.5px; color:#39435a; }
  ol li { margin-bottom:6px; }
  .models { display:flex; flex-wrap:wrap; gap:6px; margin-top:10px; }
  .chip { background:var(--soft); color:#234fb8; border-radius:6px; padding:3px 8px; font:11.5px ui-monospace,Menlo,monospace; }
  .model-picks { display:grid; grid-template-columns:1fr 1fr; gap:6px; margin-top:12px; max-height:290px; overflow:auto; }
  @media (max-width:560px) { .model-picks { grid-template-columns:1fr; } }
  .pick { display:flex; align-items:center; gap:7px; padding:7px 9px; border:1px solid var(--line);
          border-radius:8px; font:11.5px ui-monospace,Menlo,monospace; cursor:pointer; background:#fafbfe; }
  .pick:hover { border-color:#bfd0ff; background:var(--soft); }
  .pick input { width:auto; margin:0; accent-color:var(--accent); }
  .pick .done { margin-left:auto; font:10px sans-serif; color:var(--ok); font-weight:700; }
  .wb-status { margin-top:10px; font-size:12px; color:var(--muted); }
  .account-list { margin-top:14px; border-top:1px solid var(--line); padding-top:12px; }
  .account-item { display:flex; justify-content:space-between; align-items:center; gap:8px;
                  padding:7px 0; font-size:12.5px; border-bottom:1px dashed var(--line); }
  .account-item:last-child { border-bottom:0; }
  .tag { font-size:11px; padding:2px 7px; border-radius:999px; background:#eaf8f1; color:var(--ok); font-weight:600; }
  .tag.off { background:#f1f2f6; color:var(--muted); }
  .privacy { margin-top:18px; padding:13px 16px; background:#fff; border:1px dashed #c8d3ec;
             border-radius:10px; font-size:12px; color:#55617a; }
  .privacy b { color:var(--ink); }
  .sep { height:1px; background:var(--line); margin:16px 0; }
  .pool-head { display:flex; align-items:flex-start; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .mode-group { display:flex; gap:6px; }
  .mode-btn { border:1px solid var(--line); background:#f8f9fd; border-radius:8px; padding:7px 13px;
              font:inherit; font-size:12.5px; font-weight:600; color:var(--muted); cursor:pointer; }
  .mode-btn.active { border-color:var(--accent); background:var(--soft); color:var(--accent); }
  .pool-table { width:100%; border-collapse:collapse; margin-top:14px; font-size:12.5px; }
  .pool-table th { text-align:left; color:var(--muted); font-weight:600; font-size:11.5px; padding:8px 6px; border-bottom:1px solid var(--line); }
  .pool-table td { padding:9px 6px; border-bottom:1px dashed var(--line); }
  .pool-table input[type=checkbox] { width:auto; margin:0; accent-color:var(--accent); }
  .pool-table tr:last-child td { border-bottom:0; }
  .disclaimer { text-align:center; margin-top:20px; font-size:11.5px; color:#8a93a8; }
  .pool-tools { display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-top:12px; }
  .switch { display:inline-flex; align-items:center; gap:6px; font-size:12.5px; font-weight:600;
            color:var(--ink); margin:0; cursor:pointer; }
  .switch input { width:auto; margin:0; accent-color:var(--accent); }
  .sync-time { font-size:11.5px; color:var(--muted); margin-left:auto; }
  .ck-tag { display:inline-block; font-size:11px; font-weight:600; padding:2px 7px; border-radius:999px; }
  .ck-tag.claimed { background:#e8f7ef; color:var(--ok); }
  .ck-tag.available { background:#fff4e0; color:#b96a00; }
  .ck-tag.rejected { background:#fdf0f1; color:#b12c3a; }
  .pool-quota-sub { display:block; font-size:11px; color:var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>loomy2workbuddy</h1>
    <div class="svc-bar">
      <span class="svc-pill" id="svc-pill"><span class="svc-dot"></span><span id="svc-text">网关检测中…</span></span>
      <button class="btn ghost" id="btn-gw-toggle" onclick="doToggleGateway()">停止网关</button>
      <button class="btn ghost" id="btn-gw-restart" onclick="doRestartGateway()">重启</button>
      <button class="btn ghost danger" id="btn-stop-all" onclick="doStopAll()">停止全部</button>
    </div>
  </header>
  <div id="toast" class="toast"></div>

  <div class="stat-grid">
    <div class="stat"><div class="k">网关状态</div><div class="v" id="st-gw">检测中…</div></div>
    <div class="stat"><div class="k">账号数</div><div class="v" id="st-acc">—</div></div>
    <div class="stat"><div class="k">可用积分（实时同步）</div><div class="v" id="st-quota">—</div><div class="subv" id="st-quota-sub">余额 — + 每日 —</div></div>
  </div>

  <div class="grid">
    <section class="card">
      <h2>第一步 · 注册 / 登录 Loomy 账号</h2>
      <p class="hint">全流程在本页完成，成功后自动写入 <code>accounts.json</code>（权限 600）并热加载网关，无需重启。</p>
      <div class="tabs">
        <button id="tab-reg" class="active" onclick="switchTab('reg')">一键注册</button>
        <button id="tab-pwd" onclick="switchTab('pwd')">密码登录</button>
        <button id="tab-sms" onclick="switchTab('sms')">短信登录</button>
        <button id="tab-setpwd" onclick="switchTab('setpwd')">已有号设密码</button>
      </div>

      <form id="form-reg" onsubmit="event.preventDefault(); doRegister()">
        <label>手机号（未注册过讯飞账号，账号名自动识别）</label>
        <div class="row">
          <input id="reg-phone" inputmode="numeric" maxlength="11" placeholder="11 位手机号" autocomplete="tel">
          <button class="btn secondary" id="btn-reg-send" type="button" onclick="doRegisterSend()" style="flex:0 0 130px">发送验证码</button>
        </div>
        <label>短信验证码</label>
        <input id="reg-code" inputmode="numeric" maxlength="8" placeholder="收到的数字验证码" autocomplete="one-time-code">
        <label>设置密码（6~32 位，注册后用于自动续期）</label>
        <input id="reg-pass" type="password" placeholder="请记住这个密码" autocomplete="new-password">
        <div class="actions"><button class="btn" id="btn-reg" type="submit">一键注册并接入</button></div>
      </form>

      <form id="form-pwd" style="display:none" onsubmit="event.preventDefault(); doPassword()">
        <label>手机号（账号名自动识别）</label>
        <input id="pwd-phone" inputmode="numeric" maxlength="11" placeholder="11 位手机号" autocomplete="tel">
        <label>密码</label>
        <input id="pwd-pass" type="password" placeholder="讯飞账号密码" autocomplete="current-password">
        <div class="actions"><button class="btn" id="btn-pwd" type="submit">登录并接入</button></div>
      </form>

      <form id="form-sms" style="display:none" onsubmit="event.preventDefault(); doVerify()">
        <label>手机号（账号名自动识别）</label>
        <div class="row">
          <input id="sms-phone" inputmode="numeric" maxlength="11" placeholder="11 位手机号" autocomplete="tel">
          <button class="btn secondary" id="btn-send" type="button" onclick="doSendSms()" style="flex:0 0 130px">发送验证码</button>
        </div>
        <label>短信验证码</label>
        <input id="sms-code" inputmode="numeric" maxlength="8" placeholder="收到的数字验证码" autocomplete="one-time-code">
        <div class="actions"><button class="btn" id="btn-verify" type="submit">验证并接入</button></div>
      </form>

      <form id="form-setpwd" style="display:none" onsubmit="event.preventDefault(); doSetPwd()">
        <label>手机号（已用短信登录但没设过密码，自动匹配账号）</label>
        <div class="row">
          <input id="setpwd-phone" inputmode="numeric" maxlength="11" placeholder="11 位手机号" autocomplete="tel">
          <button class="btn secondary" id="btn-setpwd-send" type="button" onclick="doSetPwdSend()" style="flex:0 0 130px">发送验证码</button>
        </div>
        <label>短信验证码</label>
        <input id="setpwd-code" inputmode="numeric" maxlength="8" placeholder="收到的数字验证码" autocomplete="one-time-code">
        <label>新密码（6~32 位）</label>
        <input id="setpwd-pass" type="password" placeholder="设置后即可自动续期" autocomplete="new-password">
        <div class="actions"><button class="btn" id="btn-setpwd" type="submit">设密码并接入</button></div>
      </form>

      <div id="msg" class="msg"></div>
    </section>

    <section class="card">
      <h2>第二步 · 一键写入 WorkBuddy</h2>
      <p class="hint">勾选模型 → 直接写入 WorkBuddy 自定义服务商配置，无需手填表单。</p>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <button class="btn ghost" onclick="selectAll(true)">全选</button>
        <button class="btn ghost" onclick="selectAll(false)">取消全选</button>
        <button class="btn ghost" onclick="doChat()">发一条测试消息（消耗少量积分）</button>
      </div>
      <div class="model-picks" id="model-picks"></div>
      <div class="actions">
        <button class="btn" id="btn-apply" onclick="doApply()">一键设置到 WorkBuddy</button>
        <button class="btn secondary" id="btn-remove" onclick="doRemove()" style="flex:0 0 130px">移除已写入</button>
      </div>
      <div id="wb-out" class="msg"></div>
      <div class="wb-status" id="wb-status"></div>
      <div class="sep"></div>
      <div class="kv"><code id="cfg-url">http://127.0.0.1:17890/v1</code><button class="btn ghost" onclick="copy('cfg-url')">复制</button></div>
      <div class="kv"><code>密钥：sk-loomy</code><button class="btn ghost" onclick="copyText('sk-loomy')">复制</button></div>
      <div id="chat-out" class="msg"></div>
    </section>
  </div>

  <section class="card" style="margin-top:18px">
    <div class="pool-head">
      <div>
        <h2>账号池 · 多账号切换</h2>
        <p class="hint" style="margin:0">两个及以上账号时，可自动轮换（额度不足 / 故障自动切下一个），或手动只启用勾选的账号。</p>
      </div>
      <div class="mode-group">
        <button id="mode-auto" class="mode-btn active" onclick="setMode('auto')">自动切换</button>
        <button id="mode-manual" class="mode-btn" onclick="setMode('manual')">手动选择</button>
      </div>
    </div>
    <div id="auto-opts" style="margin-top:12px;display:flex;align-items:center;gap:10px;flex-wrap:wrap">
      <span style="font-size:12.5px;font-weight:600">自动策略：</span>
      <select id="strategy" style="width:auto;min-width:210px">
        <option value="balance">按可用积分最多（推荐）</option>
        <option value="round_robin">轮询</option>
        <option value="lru">最近最少使用</option>
      </select>
    </div>
    <div class="pool-tools">
      <label class="switch"><input type="checkbox" id="auto-checkin" checked onchange="doToggleCheckin()"> 自动每日签到</label>
      <button class="btn ghost" id="btn-checkin" onclick="doCheckin()">立即签到</button>
      <button class="btn ghost" id="btn-refresh-quota" onclick="doRefreshQuota()">刷新积分</button>
      <span class="sync-time" id="sync-time"></span>
    </div>
    <table class="pool-table">
      <thead><tr><th style="width:42px">启用</th><th>账号（自动识别）</th><th>状态</th><th>登录态</th><th>积分（余额 + 每日）</th><th>每日签到</th><th>自动续期</th><th></th></tr></thead>
      <tbody id="pool-body"></tbody>
    </table>
    <div class="actions" style="max-width:260px"><button class="btn" id="btn-switch" onclick="doSwitch()">保存切换设置</button></div>
    <div id="pool-out" class="msg"></div>
  </section>

  <div class="privacy">
    <b>隐私说明：</b>本页面由本机 Python 进程直接提供，只绑定 <code>127.0.0.1</code>，带 CSP 与同源校验，禁止任何外部资源加载。
    填写的手机号、密码、验证码仅用于调用讯飞官方账号接口（注册 / 设密 / 登录），不经过聊天对话、不写日志、不出现在命令行参数里；
    只有登录成功后的账号凭据会保存在本目录 <code>accounts.json</code>（权限 600）。
  </div>
  <div class="disclaimer">仅做技术学习交流分享，后果由使用者自行承担。by补全计划</div>
</div>
<script>
const $ = id => document.getElementById(id);
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => (
    {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function show(id, text, ok) {
  const el = $(id); el.textContent = text; el.className = 'msg show ' + (ok ? 'ok' : 'err');
}
function clearMsg(id) { $(id).className = 'msg'; $(id).textContent = ''; }
function switchTab(tab) {
  for (const t of ['reg','pwd','sms','setpwd']) {
    $('tab-' + t).classList.toggle('active', t === tab);
    $('form-' + t).style.display = t === tab ? '' : 'none';
  }
  clearMsg('msg');
}
function successText(d, verb, extra) {
  const a = d.account;
  return '✓ ' + verb + '：' + (a.label || a.name) + '，剩余 ' + a.days_left + ' 天，可用 '
    + a.available + ' 积分' + (extra || '')
    + (d.gateway_reloaded ? '，网关已热加载。' : '（请手动重启网关）');
}
async function post(path, body) {
  const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body||{})});
  const d = await r.json();
  if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}
let ALL_MODELS = [], INSTALLED = [], POOL = [], MODE = 'auto', LAST_SYNC = 0, BUSINESS_DATE = '', SVC = {};
function renderPool(d) {
  POOL = d.accounts || [];
  $('strategy').value = d.strategy || 'balance';
  $('mode-auto').classList.toggle('active', MODE === 'auto');
  $('mode-manual').classList.toggle('active', MODE === 'manual');
  $('auto-opts').style.display = MODE === 'auto' ? '' : 'none';
  $('auto-checkin').checked = d.auto_checkin !== false;
  if (d.synced_at) {
    const t = new Date(d.synced_at * 1000).toLocaleTimeString('zh-CN', {hour12:false});
    $('sync-time').textContent = '积分同步于 ' + t + ' · 每 30 秒刷新（积分缓存 2 分钟）';
  } else {
    $('sync-time').textContent = '';
  }
  const totalBal = POOL.reduce((s,a) => s + (typeof a.balance === 'number' ? a.balance : 0), 0);
  const totalDaily = POOL.reduce((s,a) => s + (typeof a.daily_balance === 'number' ? a.daily_balance : 0), 0);
  $('st-quota-sub').textContent = '余额 ' + totalBal + ' + 每日 ' + totalDaily;
  $('pool-body').innerHTML = POOL.length
    ? POOL.map(a => {
        const ck = a.daily_checkin || {};
        const isToday = ck.businessDate === d.business_date;
        const ckErr = (a.daily_checkin_error || '').trim();
        const ckHtml = ck.status === 'claimed' && isToday
          ? '<span class="ck-tag claimed">✓ 已签到</span>'
          : (ck.status === 'available'
              ? (ckErr
                  ? '<span class="ck-tag rejected" title="' + esc(ckErr) + '">暂不可领'
                    + (ck.amount ? ' +' + ck.amount : '') + '</span>'
                    + '<span class="pool-quota-sub">' + esc(ckErr) + '</span>'
                  : '<span class="ck-tag available">可签到 +' + (ck.amount || '') + '</span>')
              : (ckErr
                  ? '<span style="color:#8a93a8">' + esc(ckErr) + '</span>'
                  : '<span style="color:#8a93a8">—</span>'));
        const quotaHtml = a.available != null
          ? '<b>' + a.available + '</b><span class="pool-quota-sub">' + (a.balance ?? '—')
              + ' + ' + (a.daily_balance ?? '—') + '</span>'
          : '—';
        return '<tr><td><input type="checkbox" class="pool-check" value="' + a.name + '"'
        + (a.enabled ? ' checked' : '') + '></td>'
        + '<td><b>' + (a.label || a.name) + '</b></td>'
        + '<td>' + a.status + '</td>'
        + '<td>' + (a.days_left != null ? '剩余 ' + a.days_left + ' 天' : '—') + '</td>'
        + '<td>' + quotaHtml + '</td>'
        + '<td>' + ckHtml + '</td>'
        + '<td>' + (a.has_password ? '已开启' : '未设置') + '</td>'
        + '<td><button class="btn ghost" onclick="doRemoveAccount(' + JSON.stringify(a.label || a.name) + ')">移除</button></td></tr>';
      }).join('')
    : '<tr><td colspan="8" style="color:#8a93a8;font-size:12.5px">还没有账号，请在上方注册或登录。</td></tr>';
}
function setMode(m) {
  MODE = m;
  renderPool({accounts: POOL, strategy: $('strategy').value, auto_checkin: $('auto-checkin').checked,
              synced_at: $('sync-time').textContent ? LAST_SYNC : 0, business_date: BUSINESS_DATE});
}
async function doSwitch() {
  const btn = $('btn-switch'); btn.disabled = true; clearMsg('pool-out');
  try {
    const selected = [...document.querySelectorAll('.pool-check:checked')].map(i => i.value);
    const d = await post('/api/accounts/switch', {mode: MODE, strategy: $('strategy').value, selected: selected});
    show('pool-out', '✓ 已保存：' + (d.mode === 'auto' ? '自动切换（' + d.strategy + '）' : '手动选择')
      + '，生效账号 ' + d.active + '/' + d.total + ' 个。', true);
    await refresh();
  } catch (e) { show('pool-out', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doRemoveAccount(label) {
  clearMsg('pool-out');
  if (!confirm('确定从账号池移除 ' + label + '？')) return;
  try {
    const name = POOL.find(a => (a.label || a.name) === label)?.name || label;
    const d = await post('/api/accounts/remove', {name: name});
    show('pool-out', '✓ 已移除账号 ' + d.removed + '。', true);
    await refresh();
  } catch (e) { show('pool-out', '✗ ' + e.message, false); }
}
function renderPicks() {
  const prev = new Set([...document.querySelectorAll('#model-picks input:checked')].map(i => i.value));
  const first = !ALL_MODELS.length || (prev.size === 0 && !INSTALLED.length);
  $('model-picks').innerHTML = ALL_MODELS.length
    ? ALL_MODELS.map(m => {
        const checked = first || prev.has(m) || INSTALLED.includes(m);
        return '<label class="pick"><input type="checkbox" value="' + m + '"' + (checked ? ' checked' : '')
          + '><span>' + m + '</span>' + (INSTALLED.includes(m) ? '<span class="done">已装</span>' : '') + '</label>';
      }).join('')
    : '<div style="color:#8a93a8;font-size:12.5px">暂无模型，请确认网关已启动</div>';
  $('wb-status').textContent = INSTALLED.length
    ? '已写入 WorkBuddy ' + INSTALLED.length + ' 个模型（~/.workbuddy/models.json）。'
    : '尚未写入 WorkBuddy。勾选模型后点「一键设置到 WorkBuddy」。';
}
function selectAll(val) {
  document.querySelectorAll('#model-picks input').forEach(i => i.checked = val);
}
async function refresh() {
  try {
    const [d, wb] = await Promise.all([
      (await fetch('/api/status')).json(),
      (await fetch('/api/workbuddy/status')).json()
    ]);
    ALL_MODELS = d.models || [];
    INSTALLED = wb.installed || [];
    LAST_SYNC = d.synced_at || 0;
    BUSINESS_DATE = d.business_date || '';
    SVC = d.service || {};
    $('st-gw').textContent = d.gateway_ok ? (d.health_status === 'ok' ? '运行中' : '运行中·待登录') : '未启动';
    $('st-acc').textContent = d.accounts.length;
    const total = d.accounts.reduce((s,a) => s + (typeof a.available === 'number' ? a.available : 0), 0);
    $('st-quota').textContent = d.accounts.length ? total : '—';
    renderService();
    renderPool(d);
    renderPicks();
  } catch (e) { $('st-gw').textContent = '连接失败'; }
}
function renderService() {
  const g = SVC.gateway || {};
  const run = !!g.running;
  $('svc-pill').className = 'svc-pill' + (run ? ' on' : '');
  $('svc-text').textContent = run ? ('网关运行中' + (g.pid ? ' · PID ' + g.pid : '')) : '网关已停止';
  $('btn-gw-toggle').textContent = run ? '停止网关' : '启动网关';
}
function toast(text, ok) {
  const el = $('toast');
  if (!el) return;
  el.textContent = text;
  el.className = 'toast show ' + (ok ? 'ok' : 'err');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.className = 'toast'; }, 3500);
}
async function doToggleGateway() {
  const btn = $('btn-gw-toggle');
  const action = (SVC.gateway || {}).running ? 'stop' : 'start';
  btn.disabled = true;
  toast(action === 'start' ? '正在启动网关…' : '正在停止网关…', true);
  try {
    const d = await post('/api/service/gateway', {action});
    SVC = d.service || SVC;
    toast(d.ok !== false
      ? (action === 'start' ? '✓ 网关已启动（后台常驻，关闭 WorkBuddy 也不受影响）' : '✓ 网关已停止')
      : '✗ 操作未完成，查看 logs/gateway.out', d.ok !== false);
    await refresh();
  } catch (e) { toast('✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doRestartGateway() {
  const btn = $('btn-gw-restart');
  btn.disabled = true; toast('正在重启网关…', true);
  try {
    const d = await post('/api/service/gateway', {action:'restart'});
    SVC = d.service || SVC;
    toast(d.ok !== false ? '✓ 网关已重启' : '✗ 网关重启失败，查看 logs/gateway.out', d.ok !== false);
    await refresh();
  } catch (e) { toast('✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doStopAll() {
  if (!confirm('确定停止网关和本配置页？停止后需要运行 python3 service.py start 才能重新启动。')) return;
  try {
    await post('/api/service/stop-all', {});
    document.body.innerHTML = '<div class="stopped"><h2>服务已全部停止</h2>'
      + '<div>重新启动请在项目目录运行 <code>python3 service.py start</code></div></div>';
  } catch (e) { toast('✗ ' + e.message, false); }
}
async function doCheckin() {
  const btn = $('btn-checkin'); btn.disabled = true; clearMsg('pool-out');
  try {
    const d = await post('/api/checkin', {});
    let msg = '✓ 签到检查完成：今日已签到 ' + d.claimed_today + ' 个账号，每日积分合计 '
      + d.daily_points + '。';
    if (d.rejected && d.rejected.length) {
      msg += ' ' + d.rejected.map(r => (r.label || r.name) + '：' + r.message).join('；');
      show('pool-out', msg, false);
    } else {
      show('pool-out', msg, true);
    }
    await refresh();
  } catch (e) { show('pool-out', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doRefreshQuota() {
  const btn = $('btn-refresh-quota'); btn.disabled = true; clearMsg('pool-out');
  try {
    await post('/api/quota/refresh', {});
    show('pool-out', '✓ 已从官方接口同步最新积分。', true);
    await refresh();
  } catch (e) { show('pool-out', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doToggleCheckin() {
  clearMsg('pool-out');
  try {
    const d = await post('/api/checkin/toggle', {enabled: $('auto-checkin').checked});
    show('pool-out', '✓ 自动每日签到已' + (d.auto_checkin ? '开启（定时器与启动时自动领取）' : '关闭') + '。', true);
  } catch (e) { show('pool-out', '✗ ' + e.message, false); }
}
setInterval(() => { if (!document.hidden) refresh(); }, 30000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
async function doApply() {
  const btn = $('btn-apply'); btn.disabled = true; clearMsg('wb-out');
  try {
    const models = [...document.querySelectorAll('#model-picks input:checked')].map(i => i.value);
    const d = await post('/api/workbuddy/apply', {models: models});
    show('wb-out', '✓ 已写入 ' + d.count + ' 个模型到 WorkBuddy（' + d.path
      + '），WorkBuddy 会自动同步（若未立即出现，重启一次 WorkBuddy 即可加载）。', true);
    await refresh();
  } catch (e) { show('wb-out', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doRemove() {
  const btn = $('btn-remove'); btn.disabled = true; clearMsg('wb-out');
  try {
    const d = await post('/api/workbuddy/remove', {});
    show('wb-out', '✓ 已从 WorkBuddy 移除 ' + d.removed + ' 个 Loomy 模型（其他自定义模型不受影响）。', true);
    await refresh();
  } catch (e) { show('wb-out', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doPassword() {
  const btn = $('btn-pwd'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/password', {phone:$('pwd-phone').value, password:$('pwd-pass').value});
    show('msg', '✓ 登录成功：' + (d.account.label || d.account.name) + '，剩余 ' + d.account.days_left + ' 天，可用 '
      + d.account.available + ' 积分' + (d.gateway_reloaded ? '，网关已热加载。' : '（请手动重启网关）'), true);
    $('pwd-pass').value = '';
    await refresh();
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doSendSms() {
  const btn = $('btn-send'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/sms', {phone:$('sms-phone').value});
    show('msg', '✓ ' + d.message, true);
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doVerify() {
  const btn = $('btn-verify'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/verify', {phone:$('sms-phone').value, code:$('sms-code').value});
    show('msg', '✓ 登录成功：' + (d.account.label || d.account.name) + '，剩余 ' + d.account.days_left + ' 天，可用 '
      + d.account.available + ' 积分' + (d.gateway_reloaded ? '，网关已热加载。' : '（请手动重启网关）'), true);
    $('sms-code').value = '';
    await refresh();
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doRegisterSend() {
  const btn = $('btn-reg-send'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/register/send', {phone:$('reg-phone').value});
    show('msg', '✓ ' + d.message, true);
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doRegister() {
  const btn = $('btn-reg'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/register/submit', {phone:$('reg-phone').value,
      code:$('reg-code').value, password:$('reg-pass').value});
    show('msg', successText(d, '注册并登录成功', d.bonus_points ? '，已自动领取新手积分 +' + d.bonus_points : ''), true);
    $('reg-pass').value = ''; $('reg-code').value = '';
    await refresh();
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doSetPwdSend() {
  const btn = $('btn-setpwd-send'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/setpwd/send', {phone:$('setpwd-phone').value});
    show('msg', '✓ ' + d.message, true);
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doSetPwd() {
  const btn = $('btn-setpwd'); btn.disabled = true; clearMsg('msg');
  try {
    const d = await post('/api/setpwd/submit', {phone:$('setpwd-phone').value,
      code:$('setpwd-code').value, password:$('setpwd-pass').value});
    show('msg', successText(d, '密码已设置并接入'), true);
    $('setpwd-pass').value = ''; $('setpwd-code').value = '';
    await refresh();
  } catch (e) { show('msg', '✗ ' + e.message, false); }
  finally { btn.disabled = false; }
}
async function doChat() {
  clearMsg('chat-out');
  try {
    const d = await post('/api/chat', {});
    show('chat-out', '模型：' + d.model + ' · ' + d.latency + 's\n回复：' + d.content, true);
  } catch (e) { show('chat-out', '✗ ' + e.message, false); }
}
function copy(id) { copyText($(id).textContent); }
function copyText(t) {
  navigator.clipboard.writeText(t).then(() => {
    const el = $('msg');
    show('msg', '已复制：' + t, true);
  }).catch(() => {});
}
refresh();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "LoomyLocalSetup"

    def log_message(self, fmt, *args):
        # Never log query strings or bodies — only method, path, status.
        sys.stderr.write("[setup] %s %s %s\n" % (self.address_string(), self.command, self.path.split("?", 1)[0]))

    def _check_local(self) -> bool:
        host = self.headers.get("Host", "")
        if host not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return False
        origin = self.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"):
            return False
        return self.client_address[0] in ("127.0.0.1", "::1")

    def _send(self, status: int, body: bytes, ctype: str):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: dict, status: int = 200):
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _error(self, status: int, text: str):
        self._json({"ok": False, "error": text}, status)

    def do_GET(self):
        if not self._check_local():
            return self._error(403, "仅允许本机访问")
        if self.path in ("/", "/index.html"):
            return self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        if self.path == "/api/status":
            try:
                return self._json(api_status())
            except Exception as exc:
                return self._error(500, str(exc))
        if self.path == "/api/workbuddy/status":
            try:
                return self._json(api_workbuddy_status())
            except Exception as exc:
                return self._error(500, str(exc))
        if self.path == "/api/service/status":
            try:
                return self._json({"ok": True, "service": service_ctl.status()})
            except Exception as exc:
                return self._error(500, str(exc))
        return self._error(404, "not found")

    def do_POST(self):
        if not self._check_local():
            return self._error(403, "仅允许本机访问")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._error(400, "invalid Content-Length")
        if length <= 0 or length > MAX_BODY:
            return self._error(400, "invalid body size")
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("invalid json object")
        except Exception:
            return self._error(400, "invalid json")

        handlers = {
            "/api/password": api_password,
            "/api/sms": api_sms,
            "/api/verify": api_verify,
            "/api/register/send": api_register_send,
            "/api/register/submit": api_register_submit,
            "/api/setpwd/send": api_setpwd_send,
            "/api/setpwd/submit": api_setpwd_submit,
            "/api/workbuddy/apply": api_workbuddy_apply,
            "/api/workbuddy/remove": api_workbuddy_remove,
            "/api/accounts/switch": api_accounts_switch,
            "/api/accounts/remove": api_accounts_remove,
            "/api/checkin": api_checkin,
            "/api/checkin/toggle": api_checkin_toggle,
            "/api/quota/refresh": api_quota_refresh,
            "/api/service/gateway": api_service_gateway,
            "/api/service/stop-all": api_service_stop_all,
            "/api/chat": api_chat,
        }
        fn = handlers.get(self.path)
        if fn is None:
            return self._error(404, "not found")
        try:
            return self._json(fn(body))
        except (AccountError, PoolError, ValueError) as exc:
            return self._error(400, str(exc))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")[:300]
            return self._error(502, f"网关或上游 HTTP {exc.code}: {raw}")
        except Exception as exc:
            return self._error(500, str(exc))


def main():
    lock_accounts_file()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"本地配置页已启动：http://127.0.0.1:{PORT}  （仅本机访问，Ctrl+C 退出）", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

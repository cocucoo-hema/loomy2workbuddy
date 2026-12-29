#!/usr/bin/env python3
"""Service supervisor for loomy2workbuddy.

Runs the API gateway (17890) and the local setup page (17891) as detached
background processes, independent of the terminal / WorkBuddy session that
launched them.  The local page can stop / start / restart the gateway through
``/api/service/*``; everything can also be controlled from the command line:

    python3 service.py start            # start gateway + page (detached)
    python3 service.py stop             # stop both
    python3 service.py restart
    python3 service.py status
    python3 service.py start gateway    # only one component
    python3 service.py stop page
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Dict, Optional

ROOT = Path(__file__).resolve().parent
RUN_DIR = ROOT / "run"
LOG_DIR = ROOT / "logs"
PAGE_PORT = 17891

_PID_FILES = {"gateway": "gateway.pid", "page": "page.pid"}

#: Environment variables a host harness (WorkBuddy / sandbox broker) may inject
#: into our process. A detached daemon must NOT inherit them: they point at an
#: IPC broker that dies when the launching tool call finishes, which would make
#: every file read/write in the daemon fail later on.
_STRIP_PREFIXES = ("CODEBUDDY_SANDBOX_", "CODEBUDDY_BROKERED_",
                   "SANDBOX_CENTER_", "SANDBOX_IPC_", "SANDBOX_VFS_")
_STRIP_KEYS = {"PYTHONPATH", "PYTHONSTARTUP", "BASH_ENV", "ENV",
               "CODEBUDDY_ENV_FILE", "CODEBUDDY_DOCUMENT_IPC_ADDRESS"}


def _clean_env() -> Dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key in _STRIP_KEYS or key.startswith(_STRIP_PREFIXES):
            env.pop(key, None)
    parts = [p for p in env.get("PATH", "").split(os.pathsep)
             if p and "sandbox-center-runtime-kit" not in p]
    if parts:
        env["PATH"] = os.pathsep.join(parts)
    env["LOOMY_DAEMON"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


def _gw_port() -> int:
    try:
        env = os.environ.get("LOOMY_PORT")
        if env:
            return int(env)
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8") or "{}")
        return int(cfg.get("port") or 17890)
    except Exception:                                   # noqa: BLE001
        return 17890


def _python() -> str:
    return sys.executable or ("python" if os.name == "nt" else "python3")


# ------------------------------------------------------------------ probes

def port_open(port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_port(port: int, want_open: bool, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(port) is want_open:
            return True
        time.sleep(0.15)
    return port_open(port) is want_open


def _alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _pidfile(name: str) -> Path:
    return RUN_DIR / _PID_FILES[name]


def _read_pid(name: str) -> int:
    try:
        return int(_pidfile(name).read_text(encoding="utf-8").strip().split()[0])
    except Exception:                                   # noqa: BLE001
        return 0


def _pid_matches(pid: int, needle: str) -> bool:
    """Guard against PID reuse: the pid stored in the file must be our process."""
    if os.name == "nt":
        return True
    try:
        out = subprocess.run(["ps", "-p", str(pid), "-o", "command="],
                             capture_output=True, text=True, timeout=3).stdout
    except Exception:                                   # noqa: BLE001
        return True
    return needle in out


def _pid_on_port(port: int) -> int:
    if os.name == "nt":
        return 0
    try:
        out = subprocess.run(["lsof", "-nP", f"-tiTCP:{port}", "-sTCP:LISTEN"],
                             capture_output=True, text=True, timeout=3).stdout
    except Exception:                                   # noqa: BLE001
        return 0
    for token in out.split():
        if token.isdigit():
            return int(token)
    return 0


def _current_pid(name: str, port: int, needle: str) -> int:
    pid = _read_pid(name)
    if pid and _alive(pid) and _pid_matches(pid, needle):
        return pid
    return _pid_on_port(port)


def _terminate(pid: int, timeout: float = 6.0) -> bool:
    """SIGTERM (graceful) → SIGKILL fallback. Returns True if it is gone."""
    if not pid or not _alive(pid):
        return True
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                       capture_output=True, check=False)
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    time.sleep(0.2)
    return not _alive(pid)


# ------------------------------------------------------------------ spawn

def _spawn(name: str, argv: list, log_name: str) -> int:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    env = _clean_env()
    log_path = LOG_DIR / log_name
    with open(log_path, "ab") as logf:
        kwargs = dict(
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=subprocess.STDOUT,
            env=env,
            close_fds=True,
        )
        if os.name == "nt":
            kwargs["creationflags"] = (subprocess.DETACHED_PROCESS
                                       | subprocess.CREATE_NEW_PROCESS_GROUP)
        else:
            # new session → reparented to init/launchd when we exit, so closing
            # the terminal / WorkBuddy will NOT take the service down with it.
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **kwargs)
    _pidfile(name).write_text(str(proc.pid), encoding="utf-8")
    return proc.pid


# ------------------------------------------------------------------ status

def gateway_status() -> Dict[str, object]:
    port = _gw_port()
    running = port_open(port)
    pid = _current_pid("gateway", port, "loomy2api") if running else 0
    return {"name": "gateway", "running": running, "pid": pid or None,
            "port": port, "url": f"http://127.0.0.1:{port}"}


def page_status() -> Dict[str, object]:
    running = port_open(PAGE_PORT)
    pid = _current_pid("page", PAGE_PORT, "setup_local.py") if running else 0
    return {"name": "page", "running": running, "pid": pid or None,
            "port": PAGE_PORT, "url": f"http://127.0.0.1:{PAGE_PORT}/"}


def status() -> Dict[str, object]:
    return {"gateway": gateway_status(), "page": page_status()}


# ------------------------------------------------------------------ actions

def start_gateway() -> Dict[str, object]:
    port = _gw_port()
    if port_open(port):
        return {"ok": True, "running": True, "already": True,
                "pid": gateway_status()["pid"]}
    pid = _spawn("gateway", [_python(), "-m", "loomy2api", "serve"], "gateway.out")
    ok = _wait_port(port, True, 15.0)
    if not ok:
        _terminate(pid)
        try:
            _pidfile("gateway").unlink()
        except OSError:
            pass
    return {"ok": ok, "running": ok, "already": False, "pid": pid if ok else None}


def stop_gateway() -> Dict[str, object]:
    port = _gw_port()
    pid = _current_pid("gateway", port, "loomy2api")
    stopped = bool(pid)
    if pid:
        _terminate(pid)
    gone = _wait_port(port, False, 6.0)
    try:
        _pidfile("gateway").unlink()
    except OSError:
        pass
    return {"ok": gone, "running": not gone, "stopped": stopped, "pid": None}


def restart_gateway() -> Dict[str, object]:
    stop_gateway()
    return start_gateway()


def start_page() -> Dict[str, object]:
    if port_open(PAGE_PORT):
        return {"ok": True, "running": True, "already": True,
                "pid": page_status()["pid"]}
    pid = _spawn("page", [_python(), str(ROOT / "setup_local.py")], "page.log")
    ok = _wait_port(PAGE_PORT, True, 10.0)
    if not ok:
        _terminate(pid)
        try:
            _pidfile("page").unlink()
        except OSError:
            pass
    return {"ok": ok, "running": ok, "already": False, "pid": pid if ok else None}


def stop_page() -> Dict[str, object]:
    pid = _current_pid("page", PAGE_PORT, "setup_local.py")
    stopped = bool(pid)
    if pid:
        _terminate(pid)
    gone = _wait_port(PAGE_PORT, False, 6.0)
    try:
        _pidfile("page").unlink()
    except OSError:
        pass
    return {"ok": gone, "running": not gone, "stopped": stopped, "pid": None}


def stop_all() -> Dict[str, object]:
    gw = stop_gateway()
    pg = stop_page()
    return {"ok": bool(gw.get("ok") and pg.get("ok")), "gateway": gw, "page": pg}


# ------------------------------------------------------------------ cli

def _print_status() -> None:
    st = status()
    for key in ("gateway", "page"):
        item = st[key]
        state = "运行中" if item["running"] else "已停止"
        pid = f" · PID {item['pid']}" if item.get("pid") else ""
        print(f"{key:8s} {state} · {item['url']}{pid}")


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="loomy2workbuddy 后台服务管理")
    parser.add_argument("command", choices=["start", "stop", "restart", "status"])
    parser.add_argument("target", nargs="?", default="all",
                        choices=["all", "gateway", "page"])
    parser.add_argument("--no-open", action="store_true", help="不要自动打开配置页")
    args = parser.parse_args(argv)

    if args.command == "status":
        _print_status()
        return 0

    if args.command == "stop":
        if args.target in ("all", "gateway"):
            stop_gateway()
        if args.target in ("all", "page"):
            stop_page()
        print("已停止。")
        _print_status()
        return 0

    if args.command == "restart":
        if args.target in ("all", "gateway"):
            restart_gateway()
        if args.target in ("all", "page"):
            stop_page()
            start_page()
        print("已重启。")
        _print_status()
        return 0

    # start
    failed = False
    if args.target in ("all", "gateway"):
        res = start_gateway()
        if not res.get("ok"):
            failed = True
            print("网关启动失败，查看 logs/gateway.out", file=sys.stderr)
    if args.target in ("all", "page"):
        res = start_page()
        if not res.get("ok"):
            failed = True
            print("配置页启动失败，查看 logs/page.log", file=sys.stderr)
    _print_status()
    if not failed and args.target in ("all", "page") and not args.no_open:
        try:
            webbrowser.open(f"http://127.0.0.1:{PAGE_PORT}/")
        except Exception:                               # noqa: BLE001
            pass
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

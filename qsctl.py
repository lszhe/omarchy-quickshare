#!/usr/bin/env python3
"""CLI control helper for Omarchy Quick Share plugin."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

CONFIG_FILE = Path.home() / ".config" / "quickshare-omarchy" / "config.json"
STATE_FILE = Path.home() / ".local" / "state" / "quickshare-omarchy" / "state.json"
CTL_SOCK = Path.home() / ".local" / "state" / "quickshare-omarchy" / "ctl.sock"
SERVICE_NAME = "quickshare-omarchy.service"


from urllib.parse import unquote, urlparse


def pick_via_portal(directory: bool = False) -> list[str]:
    """Open native XDG FileChooser portal via persistent Gio/GDBus helper."""
    helper = str(Path(__file__).resolve().parent / "portal_pick.py")
    cmd = ["/usr/bin/python3", helper] + (["--dir"] if directory else [])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=190)
        if res.returncode != 0 or not res.stdout.strip():
            return []
        data = json.loads(res.stdout.strip())
        return data if isinstance(data, list) else []
    except Exception:
        return []


def is_service_active() -> bool:
    r = subprocess.run(["systemctl", "--user", "is-active", SERVICE_NAME], capture_output=True, text=True)
    return r.stdout.strip() == "active"


def is_service_enabled() -> bool:
    r = subprocess.run(["systemctl", "--user", "is-enabled", SERVICE_NAME], capture_output=True, text=True)
    return r.stdout.strip() == "enabled"


def load_config() -> dict[str, Any]:
    cfg = {
        "device_name": socket.gethostname() or "Omarchy",
        "visible": True,
        "download_dir": str(Path.home() / "Downloads"),
        "port": 0,
    }
    if CONFIG_FILE.exists():
        try:
            loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg.update({k: v for k, v in loaded.items() if k in cfg})
        except Exception:
            pass
    return cfg


def save_config(cfg: dict[str, Any]) -> None:
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


def send_ipc(payload: dict[str, Any]) -> dict[str, Any] | None:
    if not CTL_SOCK.exists():
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    try:
        s.connect(str(CTL_SOCK))
        s.sendall(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        raw = s.recv(65536).decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {"ok": True}
    except Exception:
        return None
    finally:
        s.close()


def cmd_status() -> None:
    running = is_service_active()
    autostart = is_service_enabled()
    cfg = load_config()
    state: dict[str, Any] = {}
    if STATE_FILE.exists():
        try:
            state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            state = {}

    out = {
        "running": running,
        "autostart": autostart,
        "port": state.get("port", 0) if running else 0,
        "device_name": state.get("device_name", cfg["device_name"]) if running else cfg["device_name"],
        "visible": bool(state.get("visible", cfg["visible"])) if running else bool(cfg["visible"]),
        "download_dir": state.get("download_dir", cfg["download_dir"]) if running else cfg["download_dir"],
        "peers": state.get("peers", []) if running else [],
        "transfers": state.get("transfers", []),
    }
    print(json.dumps(out, ensure_ascii=False))


def main() -> int:
    if len(sys.argv) < 2:
        cmd_status()
        return 0

    cmd = sys.argv[1]
    if cmd == "status":
        cmd_status()
        return 0
    if cmd == "start":
        subprocess.run(["systemctl", "--user", "start", SERVICE_NAME], check=True)
        return 0
    if cmd == "stop":
        subprocess.run(["systemctl", "--user", "stop", SERVICE_NAME], check=True)
        return 0
    if cmd == "restart":
        subprocess.run(["systemctl", "--user", "restart", SERVICE_NAME], check=True)
        return 0
    if cmd == "set-autostart":
        on = len(sys.argv) > 2 and sys.argv[2] in ("on", "true", "1")
        subprocess.run(["systemctl", "--user", "enable" if on else "disable", SERVICE_NAME], check=True)
        return 0
    if cmd == "set-visibility":
        vis = len(sys.argv) > 2 and sys.argv[2] in ("on", "true", "1")
        resp = send_ipc({"cmd": "set_visibility", "visible": vis})
        if resp is None:
            cfg = load_config()
            cfg["visible"] = vis
            save_config(cfg)
        return 0
    if cmd == "set-name":
        name = sys.argv[2].strip() if len(sys.argv) > 2 else ""
        if not name:
            print("名称不能为空", file=sys.stderr)
            return 1
        resp = send_ipc({"cmd": "set_name", "name": name})
        if resp is None:
            cfg = load_config()
            cfg["device_name"] = name[:64]
            save_config(cfg)
        elif not resp.get("ok"):
            print(resp.get("error", "设置失败"), file=sys.stderr)
            return 1
        return 0
    if cmd == "set-download-dir":
        d = sys.argv[2].strip() if len(sys.argv) > 2 else ""
        if not d:
            return 1
        resp = send_ipc({"cmd": "set_download_dir", "dir": d})
        if resp is None:
            cfg = load_config()
            p = Path(d).expanduser()
            p.mkdir(parents=True, exist_ok=True)
            cfg["download_dir"] = str(p)
            save_config(cfg)
        return 0
    if cmd == "scan":
        send_ipc({"cmd": "scan"})
        return 0
    if cmd == "send":
        if len(sys.argv) < 4:
            return 1
        peer_id = sys.argv[2]
        files = []
        for f in sys.argv[3:]:
            if f.startswith("file://"):
                from urllib.parse import unquote, urlparse
                files.append(unquote(urlparse(f).path))
            else:
                files.append(f)
        resp = send_ipc({"cmd": "send", "peer_id": peer_id, "files": files})
        if not resp or not resp.get("ok"):
            print((resp or {}).get("error", "发送失败，请确认后台服务已启动"), file=sys.stderr)
            return 1
        return 0
    if cmd in ("accept", "reject"):
        if len(sys.argv) < 3:
            return 1
        resp = send_ipc({"cmd": cmd, "transfer_id": sys.argv[2]})
        return 0 if resp and resp.get("ok") else 1
    if cmd == "clear-history":
        send_ipc({"cmd": "clear_history"})
        return 0
    if cmd == "pick-and-send":
        if len(sys.argv) < 3:
            return 1
        peer_id = sys.argv[2]
        files = pick_via_portal(directory=False)
        if not files:
            return 0
        resp = send_ipc({"cmd": "send", "peer_id": peer_id, "files": files})
        if not resp or not resp.get("ok"):
            print((resp or {}).get("error", "发送失败，请确认后台服务已启动"), file=sys.stderr)
            return 1
        return 0
    if cmd == "pick-download-dir":
        dirs = pick_via_portal(directory=True)
        if not dirs:
            return 0
        d = dirs[0]
        resp = send_ipc({"cmd": "set_download_dir", "dir": d})
        if resp is None:
            cfg = load_config()
            p = Path(d).expanduser()
            p.mkdir(parents=True, exist_ok=True)
            cfg["download_dir"] = str(p)
            save_config(cfg)
        return 0
    if cmd == "open-downloads":
        cfg = load_config()
        d = Path(cfg["download_dir"]).expanduser()
        d.mkdir(parents=True, exist_ok=True)
        subprocess.Popen(["xdg-open", str(d)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return 0

    print(f"Unknown command: {cmd}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

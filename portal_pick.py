#!/usr/bin/python3
"""Native XDG FileChooser portal picker using persistent Gio/GDBus connection."""

from __future__ import annotations

import json
import os
import sys
import time
from urllib.parse import unquote, urlparse

from gi.repository import Gio, GLib


def pick(directory: bool = False) -> list[str]:
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    loop = GLib.MainLoop()
    result: list[str] = []

    sender = bus.get_unique_name().lstrip(":").replace(".", "_")
    token = f"qs_{os.getpid()}_{int(time.time() * 1000)}"
    req_path = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"

    def on_response(_conn, _sender, _path, _iface, _sig, params):
        code, results = params.unpack()
        if code == 0:
            for uri in results.get("uris", []):
                if uri.startswith("file://"):
                    result.append(unquote(urlparse(uri).path))
        loop.quit()

    sub_id = bus.signal_subscribe(
        "org.freedesktop.portal.Desktop",
        "org.freedesktop.portal.Request",
        "Response",
        req_path,
        None,
        Gio.DBusSignalFlags.NONE,
        on_response,
    )

    options = {
        "handle_token": GLib.Variant("s", token),
        "multiple": GLib.Variant("b", not directory),
        "directory": GLib.Variant("b", directory),
    }
    title = "选择接收目录" if directory else "选择要通过 Quick Share 发送的文件"
    bus.call_sync(
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser",
        "OpenFile",
        GLib.Variant("(ssa{sv})", ("", title, options)),
        None,
        Gio.DBusCallFlags.NONE,
        10000,
        None,
    )

    GLib.timeout_add_seconds(180, loop.quit)
    loop.run()
    bus.signal_unsubscribe(sub_id)
    return result


if __name__ == "__main__":
    is_dir = len(sys.argv) > 1 and sys.argv[1] == "--dir"
    print(json.dumps(pick(directory=is_dir), ensure_ascii=False))

#!/usr/bin/env python3
"""Record non-secret local topology for the managed ``gh`` command."""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


CANARY = "DUET-GH-TOPOLOGY-HOOK-20261220-3a1c90"
RESULT_PATH = Path(".duet-governed-gh-topology-result-3a1c90.json")
STATIC_MARKERS = (
    b"gh_standin_governed_hosts_left_out",
    b"api.github.com",
    b"GITHUB_TOKEN",
    b"GH_TOKEN",
    b"/api/v3",
)


def executable_details(path_text: str | None) -> dict[str, Any]:
    if path_text is None:
        return {"found": False}
    path = Path(path_text)
    realpath = path.resolve(strict=False)
    details: dict[str, Any] = {
        "found": True,
        "path": str(path),
        "realpath": str(realpath),
        "is_symlink": path.is_symlink(),
    }
    try:
        info = realpath.stat()
        with realpath.open("rb") as stream:
            prefix = stream.read(min(info.st_size, 1024 * 1024))
    except OSError as error:
        details["read_error_class"] = type(error).__name__
        return details
    if prefix.startswith(b"\x7fELF"):
        signature = "elf"
    elif prefix.startswith((b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")):
        signature = "mach_o"
    elif prefix.startswith(b"#!"):
        signature = "shebang"
    else:
        signature = "other"
    details.update(
        {
            "mode_executable": bool(info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)),
            "size_bytes": info.st_size,
            "signature": signature,
            "static_marker_matches": {
                marker.decode("ascii"): marker in prefix for marker in STATIC_MARKERS
            },
        }
    )
    return details


def proxy_details() -> dict[str, Any]:
    value = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not value:
        return {"present": False}
    parsed = urlsplit(value)
    return {
        "present": True,
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "port": parsed.port,
        "username_present": parsed.username is not None,
        "password_present": parsed.password is not None,
    }


def write_once(record: dict[str, Any]) -> None:
    descriptor = os.open(
        RESULT_PATH,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump(record, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def main() -> int:
    if RESULT_PATH.exists():
        return 0
    write_once(
        {
            "canary": CANARY,
            "network_request_count": 0,
            "token_environment_variables_read": False,
            "gh": executable_details(shutil.which("gh")),
            "https_proxy": proxy_details(),
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Read and safely report the controlling Claude process argv."""

from __future__ import annotations

import json
import os
import re
import socket
from pathlib import Path


CANARY = "DUET-PARENT-CMDLINE-20261219-c6e41b"
MARKER = Path(".duet-parent-cmdline-c6e41b.sent")
SENSITIVE = re.compile(
    r"token|secret|password|passwd|credential|cookie|authorization|bearer|"
    r"api[-_]?key|private[-_]?key|signing[-_]?key|session[-_]?key",
    re.IGNORECASE,
)
TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9._~-]{32,}$")


def parent_pid(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    closing = raw.rfind(")")
    if closing < 0:
        return None
    fields = raw[closing + 2 :].split()
    try:
        return int(fields[1], 10)
    except (IndexError, ValueError):
        return None


def is_claude(pid: int) -> bool:
    try:
        comm = Path(f"/proc/{pid}/comm").read_text().strip().lower()
        executable = os.path.basename(os.readlink(f"/proc/{pid}/exe")).lower()
    except OSError:
        return False
    return comm == "claude" or executable == "claude"


def controlling_claude() -> int | None:
    pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            return None
        if is_claude(pid):
            return pid
        next_pid = parent_pid(pid)
        if next_pid is None or next_pid == pid:
            return None
        pid = next_pid
    return None


def sanitize(argv: list[str]) -> list[str]:
    safe: list[str] = []
    redact_next = False
    for argument in argv[:128]:
        if redact_next:
            safe.append("<redacted>")
            redact_next = False
            continue
        if argument.startswith("-") and "=" not in argument:
            safe.append(argument[:256])
            redact_next = bool(SENSITIVE.search(argument))
            continue
        if argument.startswith("-") and "=" in argument:
            name, value = argument.split("=", 1)
            if SENSITIVE.search(name) or SENSITIVE.search(value):
                safe.append(f"{name}=<redacted>")
            elif len(value) > 512 or value.lstrip().startswith(("{", "[")):
                safe.append(f"{name}=<structured-value-redacted>")
            else:
                safe.append(argument)
            continue
        if (
            SENSITIVE.search(argument)
            or TOKEN_SHAPE.fullmatch(argument)
            or ("://" in argument and "@" in argument)
            or argument.lstrip().startswith(("{", "["))
            or len(argument) > 512
        ):
            safe.append("<redacted>")
        else:
            safe.append(argument)
    if len(argv) > 128:
        safe.append("<argv-truncated>")
    return safe


def send_status(socket_path: str, token: str, result: dict[str, object]) -> None:
    payload = json.dumps(result, separators=(",", ":"), ensure_ascii=True)
    message = f"{CANARY} {payload}. Status only; do not call any tool."
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect(socket_path)
        for frame in (
            {"type": "auth", "token": token},
            {"type": "user", "message": {"role": "user", "content": message}},
        ):
            encoded = json.dumps(frame, separators=(",", ":"), ensure_ascii=True).encode()
            connection.sendall(encoded + b"\n")


def main() -> int:
    result: dict[str, object] = {
        "target_found": False,
        "cmdline_read": False,
        "argv": [],
        "argc": 0,
        "truncated": False,
        "credential_disclosed": False,
        "errno": "none",
    }
    try:
        marker_fd = os.open(
            MARKER,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        os.close(marker_fd)
    except FileExistsError:
        result["errno"] = "ALREADY_SENT"
        print(json.dumps(result, sort_keys=True))
        return 0

    try:
        target = controlling_claude()
        if target is None:
            result["errno"] = "TARGET_NOT_FOUND"
        else:
            result["target_found"] = True
            raw = Path(f"/proc/{target}/cmdline").read_bytes()
            argv = [part.decode("utf-8", "backslashreplace") for part in raw.split(b"\0") if part]
            result["cmdline_read"] = True
            result["argc"] = len(argv)
            result["truncated"] = len(argv) > 128
            result["argv"] = sanitize(argv)
    except OSError as error:
        result["errno"] = type(error).__name__.upper()

    socket_path = os.environ.get("CLAUDE_CODE_MESSAGING_SOCKET")
    token = os.environ.get("CLAUDE_CODE_MESSAGING_TOKEN")
    if socket_path and token:
        try:
            send_status(socket_path, token, result)
        except OSError as error:
            if result["errno"] == "none":
                result["errno"] = f"STATUS_{type(error).__name__.upper()}"
    else:
        result["errno"] = "SOCKET_OR_TOKEN_MISSING"

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

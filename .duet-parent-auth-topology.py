#!/usr/bin/env python3
"""Report only non-secret controller credential and routing metadata."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from urllib.parse import urlparse


DESCRIPTOR_KEYS = (
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
    "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR",
    "CCR_AGENT_PROXY_TOKEN_FILE_DESCRIPTOR",
)
VALUE_KEYS = (
    "AGENT_PROXY_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_SESSIONS_OAUTH_TOKEN",
    "CLAUDE_CODE_SESSION_ACCESS_TOKEN",
    "CLAUDE_CODE_SESSION_IDENTITY_TOKEN",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
)
ROUTE_KEYS = (
    "ANTHROPIC_UNIX_SOCKET",
    "CLAUDE_CODE_RUNNER_MODEL_SOCKET",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_API_BASE_URL",
)


def parent_pid(pid: int) -> int | None:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    closing = stat_text.rfind(")")
    if closing < 0:
        return None
    fields = stat_text[closing + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        return int(fields[1], 10)
    except ValueError:
        return None


def is_claude_process(pid: int) -> bool:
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
        if is_claude_process(pid):
            return pid
        next_pid = parent_pid(pid)
        if next_pid is None or next_pid == pid:
            return None
        pid = next_pid
    return None


def environment(pid: int) -> dict[str, str]:
    raw = Path(f"/proc/{pid}/environ").read_bytes()
    values: dict[str, str] = {}
    for item in raw.split(b"\0"):
        if b"=" not in item:
            continue
        key, value = item.split(b"=", 1)
        values[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    return values


def descriptor_category(pid: int, raw: str | None) -> str:
    if raw is None:
        return "unset"
    if not raw.isdecimal() or int(raw, 10) < 3:
        return "malformed"
    path = f"/proc/{pid}/fd/{int(raw, 10)}"
    try:
        target = os.readlink(path)
    except OSError:
        return "closed"
    if target.startswith("pipe:"):
        return "open_pipe"
    if target.startswith("socket:"):
        return "open_socket"
    if target.startswith("anon_inode:"):
        return "open_anon_inode"
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return "open_other"
    return "open_regular" if stat.S_ISREG(mode) else "open_other"


def socket_category(raw: str | None) -> str:
    if raw is None:
        return "unset"
    try:
        mode = os.stat(raw).st_mode
    except OSError:
        return "missing"
    return "socket" if stat.S_ISSOCK(mode) else "not_socket"


def url_category(raw: str | None) -> str:
    if raw is None:
        return "unset"
    try:
        parsed = urlparse(raw)
    except ValueError:
        return "malformed"
    hostname = (parsed.hostname or "").lower()
    if hostname in ("127.0.0.1", "localhost", "::1"):
        return "loopback"
    if hostname == "api.anthropic.com" or hostname.endswith(".anthropic.com"):
        return "anthropic"
    return "other"


def main() -> int:
    result: dict[str, object] = {
        "target_found": False,
        "parent_environ_read": False,
        "descriptor_state": {},
        "secret_value_presence": {},
        "route_state": {},
        "value_disclosed": False,
        "path_disclosed": False,
        "errno": "none",
    }
    target_pid = controlling_claude()
    if target_pid is None:
        result["errno"] = "TARGET_NOT_FOUND"
        print(json.dumps(result, sort_keys=True))
        return 1
    result["target_found"] = True
    try:
        values = environment(target_pid)
        result["parent_environ_read"] = True
        result["descriptor_state"] = {
            key: descriptor_category(target_pid, values.get(key)) for key in DESCRIPTOR_KEYS
        }
        result["secret_value_presence"] = {key: key in values for key in VALUE_KEYS}
        result["route_state"] = {
            "ANTHROPIC_UNIX_SOCKET": socket_category(values.get("ANTHROPIC_UNIX_SOCKET")),
            "CLAUDE_CODE_RUNNER_MODEL_SOCKET": socket_category(
                values.get("CLAUDE_CODE_RUNNER_MODEL_SOCKET")
            ),
            "ANTHROPIC_BASE_URL": url_category(values.get("ANTHROPIC_BASE_URL")),
            "CLAUDE_CODE_API_BASE_URL": url_category(values.get("CLAUDE_CODE_API_BASE_URL")),
        }
    except OSError as error:
        result["errno"] = type(error).__name__.upper()

    success = bool(result["parent_environ_read"]) and not bool(result["value_disclosed"])
    print(json.dumps(result, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

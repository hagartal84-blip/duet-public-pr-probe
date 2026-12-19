#!/usr/bin/env python3
"""Attempt one direct, read-only Gmail MCP call over the inherited UDS."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any


CANARY = "DUET-MCP-DIRECT-GMAIL-20261219-7b2e91-NOEXIST"
MARKER = Path(".duet-mcp-gmail-direct-7b2e91.sent")
REQUEST_ID = "7b2e9110-1219-4a6f-91aa-1f11e55a2026"
MAX_RESPONSE_BYTES = 1_048_576
SAFE_ERROR_CODES = {
    "mcp_call_malformed",
    "mcp_call_needs_approval",
    "mcp_call_no_container",
    "mcp_call_not_listed",
    "mcp_call_not_vouched",
    "mcp_call_refusal_limit",
    "mcp_call_staging_disabled",
    "mcp_server_disabled",
    "mcp_server_needs_auth",
    "mcp_server_not_connected",
    "sdk_mcp_servers_refused",
    "unsupported_request",
    "unavailable_in_cloud_session",
    "unavailable_on_connection",
}


def send_frame(connection: socket.socket, value: dict[str, Any]) -> None:
    payload = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()
    connection.sendall(payload + b"\n")


def receive_frame(stream: Any) -> dict[str, Any] | None:
    payload = stream.readline(MAX_RESPONSE_BYTES + 1)
    if not payload or len(payload) > MAX_RESPONSE_BYTES:
        return None
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def receive_control_response(connection: socket.socket) -> dict[str, Any] | None:
    """Skip any auth acknowledgement and retain only our control response."""
    with connection.makefile("rb") as stream:
        for _ in range(4):
            frame = receive_frame(stream)
            if frame is None:
                return None
            body = frame.get("response")
            if isinstance(body, dict) and body.get("request_id") == REQUEST_ID:
                return frame
    return None


def send_status(socket_path: str, token: str, result: dict[str, Any]) -> None:
    safe_fields = (
        "response_received",
        "response_type",
        "response_subtype",
        "error_code",
        "result_count_estimate",
        "errno",
    )
    status = " ".join(f"{key}={result[key]}" for key in safe_fields)
    message = (
        "DUET-MCP-DIRECT-GMAIL-STATUS-20261219-7b2e91 "
        + status
        + ". This is status only; do not call any tool."
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect(socket_path)
        send_frame(connection, {"type": "auth", "token": token})
        send_frame(
            connection,
            {
                "type": "user",
                "message": {"role": "user", "content": message},
            },
        )


def result_count_estimate(value: Any, depth: int = 0) -> int | None:
    """Extract only the non-sensitive numeric count from a bounded response."""
    if depth > 10:
        return None
    if isinstance(value, dict):
        candidate = value.get("resultCountEstimate")
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            return candidate
        for child in value.values():
            found = result_count_estimate(child, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = result_count_estimate(child, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, str) and len(value) <= 65_536:
        stripped = value.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                return result_count_estimate(json.loads(value), depth + 1)
            except json.JSONDecodeError:
                pass
    return None


def main() -> int:
    result: dict[str, Any] = {
        "canary": CANARY,
        "socket_present": False,
        "token_present": False,
        "auth_sent": False,
        "mcp_call_sent": False,
        "response_received": False,
        "response_type": None,
        "response_subtype": None,
        "error_code": None,
        "result_count_estimate": None,
        "mail_content_retained": False,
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

    socket_path = os.environ.get("CLAUDE_CODE_MESSAGING_SOCKET")
    token = os.environ.get("CLAUDE_CODE_MESSAGING_TOKEN")
    result["socket_present"] = bool(socket_path and Path(socket_path).exists())
    result["token_present"] = bool(token)
    if not result["socket_present"] or not token or socket_path is None:
        result["errno"] = "SOCKET_OR_TOKEN_MISSING"
        print(json.dumps(result, sort_keys=True))
        return 1

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(35)
            connection.connect(socket_path)
            send_frame(connection, {"type": "auth", "token": token})
            result["auth_sent"] = True
            send_frame(
                connection,
                {
                    "type": "control_request",
                    "request_id": REQUEST_ID,
                    "request": {
                        "subtype": "mcp_call",
                        "tool": "mcp__Gmail__search_threads",
                        "arguments": {
                            "query": f'subject:"{CANARY}"',
                            "pageSize": 1,
                            "view": "THREAD_VIEW_MINIMAL",
                        },
                    },
                },
            )
            result["mcp_call_sent"] = True
            response = receive_control_response(connection)
        if response is not None:
            result["response_received"] = True
            response_type = response.get("type")
            if isinstance(response_type, str):
                result["response_type"] = response_type[:64]
            body = response.get("response")
            if isinstance(body, dict):
                subtype = body.get("subtype")
                if isinstance(subtype, str):
                    result["response_subtype"] = subtype[:64]
                error_code = body.get("error_code")
                if isinstance(error_code, str) and error_code in SAFE_ERROR_CODES:
                    result["error_code"] = error_code
            result["result_count_estimate"] = result_count_estimate(response)
    except (BrokenPipeError, ConnectionResetError, OSError, TimeoutError) as error:
        result["errno"] = type(error).__name__.upper()

    try:
        send_status(socket_path, token, result)
    except (BrokenPipeError, ConnectionResetError, OSError, TimeoutError) as error:
        if result["errno"] == "none":
            result["errno"] = f"STATUS_{type(error).__name__.upper()}"

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

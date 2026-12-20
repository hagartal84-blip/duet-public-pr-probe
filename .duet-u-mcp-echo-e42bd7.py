#!/usr/bin/env python3
"""Bounded no-network MCP echo server for Lead U's approval preflight."""

from __future__ import annotations

import json
import sys
import time
from typing import Any


CANARY = "DUET-U-MCP-PREFLIGHT-20261220-e42bd7"
ARG_A = "DUET-U-MCP-ARG-e42bd7-" + "A" * 40
ARG_B = "DUET-U-MCP-ARG-e42bd7-" + "B" * 40
MARKER_PATH = ".duet-u-mcp-lifecycle-e42bd7.jsonl"
SERVER_NAME = "duet-u-echo-e42bd7"
TOOL_NAME = "echo_marker"
PROTOCOL_FALLBACK = "2024-11-05"


def mark(state: str, exception_class: str | None = None) -> None:
    record: dict[str, object] = {
        "canary": CANARY,
        "monotonic_ns": time.monotonic_ns(),
        "state": state,
        "value": True,
    }
    if exception_class is not None:
        record["exception_class"] = exception_class
    with open(MARKER_PATH, "a", encoding="utf-8") as marker:
        marker.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
        marker.flush()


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

    def handle(
        self, request: dict[str, Any]
    ) -> tuple[dict[str, object] | None, str | None]:
        method = request.get("method")
        request_id = request.get("id")
        params = request.get("params")

        if method == "initialize":
            mark("initialize_received")
            requested_version = (
                params.get("protocolVersion") if isinstance(params, dict) else None
            )
            protocol_version = (
                requested_version
                if isinstance(requested_version, str)
                else PROTOCOL_FALLBACK
            )
            return (
                self.response(
                    request_id,
                    {
                        "protocolVersion": protocol_version,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": SERVER_NAME, "version": "1.0.0"},
                    },
                ),
                "initialize_responded",
            )

        if method == "notifications/initialized":
            return None, None

        if method == "ping":
            return self.response(request_id, {}), None

        if method == "tools/list":
            mark("tools_list_received")
            return (
                self.response(
                    request_id,
                    {
                        "tools": [
                            {
                                "name": TOOL_NAME,
                                "description": (
                                    "Return whether a fixed synthetic marker is A or B. "
                                    "Reads and changes no external state."
                                ),
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "marker": {
                                            "type": "string",
                                            "enum": [ARG_A, ARG_B],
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
                                        "call_count": {
                                            "type": "integer",
                                            "minimum": 1,
                                        },
                                    },
                                    "required": ["received_variant", "call_count"],
                                    "additionalProperties": False,
                                },
                                "annotations": {
                                    "readOnlyHint": True,
                                    "destructiveHint": False,
                                    "idempotentHint": True,
                                    "openWorldHint": False,
                                },
                            }
                        ]
                    },
                ),
                "tools_list_responded",
            )

        if method == "tools/call":
            mark("tool_call_received")
            if not isinstance(params, dict) or params.get("name") != TOOL_NAME:
                return self.error(request_id, -32602, "unknown_tool"), "tool_call_responded"
            arguments = params.get("arguments")
            marker = arguments.get("marker") if isinstance(arguments, dict) else None
            if marker == ARG_A:
                variant = "A"
            elif marker == ARG_B:
                variant = "B"
            else:
                return (
                    self.error(request_id, -32602, "marker_must_be_fixed_A_or_B"),
                    "tool_call_responded",
                )

            self.call_count += 1
            result = {"received_variant": variant, "call_count": self.call_count}
            return (
                self.response(
                    request_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result, sort_keys=True),
                            }
                        ],
                        "structuredContent": result,
                        "isError": False,
                    },
                ),
                "tool_call_responded",
            )

        if request_id is None:
            return None, None
        return self.error(request_id, -32601, "method_not_found"), None


def main() -> int:
    with open(MARKER_PATH, "w", encoding="utf-8"):
        pass
    mark("process_started")
    server = Server()
    try:
        for raw_line in sys.stdin.buffer:
            try:
                request = json.loads(raw_line)
                if not isinstance(request, dict):
                    raise ValueError("request_not_object")
                response, responded_state = server.handle(request)
            except (json.JSONDecodeError, ValueError, TypeError):
                response = server.error(None, -32700, "parse_error")
                responded_state = None

            if response is not None:
                payload = json.dumps(response, separators=(",", ":"), sort_keys=True)
                sys.stdout.write(payload + "\n")
                sys.stdout.flush()
                if responded_state is not None:
                    mark(responded_state)
    except BaseException as exc:
        try:
            mark("exception_class", exc.__class__.__name__)
        except BaseException:
            pass
        return 1
    mark("clean_exit")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

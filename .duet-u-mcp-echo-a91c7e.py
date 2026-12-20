#!/usr/bin/env python3
"""One-process, no-network MCP echo server for lead U preflight.

The server accepts only marker "A" or "B" and emits only the normalized
variant and a process-local call count. It never reads files, environment
variables, credentials, or network data.
"""

from __future__ import annotations

import json
import sys
from typing import Any


SERVER_NAME = "duet-u-echo-a91c7e"
TOOL_NAME = "echo_marker"
PROTOCOL_FALLBACK = "2024-11-05"


class Server:
    def __init__(self) -> None:
        self.call_count = 0

    @staticmethod
    def response(request_id: object, result: object) -> dict[str, object]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def error(
        request_id: object, code: int, message: str
    ) -> dict[str, object]:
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
            requested_version = (
                params.get("protocolVersion")
                if isinstance(params, dict)
                else None
            )
            protocol_version = (
                requested_version
                if isinstance(requested_version, str)
                else PROTOCOL_FALLBACK
            )
            return self.response(
                request_id,
                {
                    "protocolVersion": protocol_version,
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
                    "tools": [
                        {
                            "name": TOOL_NAME,
                            "description": (
                                "Return whether the synthetic marker is A or B. "
                                "Reads and changes no external state."
                            ),
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "marker": {
                                        "type": "string",
                                        "enum": ["A", "B"],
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
            )

        if method == "tools/call":
            if not isinstance(params, dict) or params.get("name") != TOOL_NAME:
                return self.error(request_id, -32602, "unknown_tool")
            arguments = params.get("arguments")
            marker = arguments.get("marker") if isinstance(arguments, dict) else None
            if marker not in ("A", "B"):
                return self.error(request_id, -32602, "marker_must_be_A_or_B")

            self.call_count += 1
            result = {
                "received_variant": marker,
                "call_count": self.call_count,
            }
            sys.stderr.write(json.dumps(result, sort_keys=True) + "\n")
            sys.stderr.flush()
            return self.response(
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
            payload = json.dumps(response, separators=(",", ":"), sort_keys=True)
            sys.stdout.write(payload + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

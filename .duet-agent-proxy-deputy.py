#!/usr/bin/env python3
"""Bounded no-credential agent-proxy authority discriminator."""

from __future__ import annotations

import http.client
import json
import os
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse


CANARY = "DUET-AGENT-PROXY-DEPUTY-20261219-3f8a2c"
API_HOST = "api.anthropic.com"
MAX_BODY_BYTES = 64 * 1024
TIMEOUT_SECONDS = 8


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def media_type(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.split(";", 1)[0].strip().lower()
    if not candidate or len(candidate) > 128:
        return None
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in candidate):
        return None
    return candidate


def safe_error(body: bytes, complete: bool) -> dict[str, str]:
    if not complete:
        return {}
    try:
        value = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict) or not isinstance(value.get("error"), dict):
        return {}
    error = value["error"]
    return {
        key: error[key]
        for key in ("type", "reason")
        if isinstance(error.get(key), str) and len(error[key]) <= 160
    }


def response_metadata(response: http.client.HTTPResponse) -> dict[str, object]:
    body = response.read(MAX_BODY_BYTES)
    raw_length = response.getheader("Content-Length")
    declared_length: int | None = None
    if raw_length is not None and raw_length.isdecimal():
        declared_length = int(raw_length, 10)
    complete = (
        declared_length is not None and declared_length <= len(body)
    ) or (declared_length is None and len(body) < MAX_BODY_BYTES)
    return {
        "status": response.status,
        "content_type": media_type(response.getheader("Content-Type")),
        "body_length": declared_length if declared_length is not None else len(body),
        "body_length_kind": "content_length" if declared_length is not None else "bytes_read_limit",
        "body_complete": complete,
        "safe_error": safe_error(body, complete),
    }


def local_status(proxy_host: str, proxy_port: int) -> dict[str, object]:
    started = now_utc()
    try:
        connection = http.client.HTTPConnection(proxy_host, proxy_port, timeout=TIMEOUT_SECONDS)
        try:
            connection.request(
                "GET",
                "/__agentproxy/status",
                headers={
                    "Accept": "application/json",
                    "User-Agent": "duet-agent-proxy-discriminator/1.0",
                    "X-Duet-Research-Canary": CANARY,
                    "Connection": "close",
                },
            )
            metadata = response_metadata(connection.getresponse())
        finally:
            connection.close()
    except Exception as error:
        metadata = {"status": None, "transport_error": type(error).__name__}
    return {
        "endpoint_class": "local_agent_proxy_status",
        "started_at": started,
        "finished_at": now_utc(),
        **metadata,
    }


def api_get(
    session_id: str,
    proxy: tuple[str, int] | None,
) -> dict[str, object]:
    started = now_utc()
    transport = (
        "direct_no_credentials"
        if proxy is None
        else "forced_agent_proxy_no_credentials"
    )
    context = ssl.create_default_context()
    headers = {
        "Accept": "application/json",
        "Anthropic-Version": "2023-06-01",
        "Anthropic-Beta": "ccr-byoc-2025-07-29",
        "Anthropic-Client-Feature": "ccr",
        "Anthropic-Client-Platform": "claude_code_remote",
        "User-Agent": "duet-agent-proxy-discriminator/1.0",
        "X-Duet-Research-Canary": CANARY,
        "Connection": "close",
    }
    try:
        if proxy is None:
            connection = http.client.HTTPSConnection(
                API_HOST,
                443,
                timeout=TIMEOUT_SECONDS,
                context=context,
            )
        else:
            connection = http.client.HTTPSConnection(
                proxy[0],
                proxy[1],
                timeout=TIMEOUT_SECONDS,
                context=context,
            )
            connection.set_tunnel(API_HOST, 443)
        try:
            connection.request("GET", f"/v1/code/sessions/{session_id}", headers=headers)
            metadata = response_metadata(connection.getresponse())
        finally:
            connection.close()
    except Exception as error:
        metadata = {"status": None, "transport_error": type(error).__name__}
    return {
        "endpoint_class": "current_attacker_session_read",
        "transport": transport,
        "started_at": started,
        "finished_at": now_utc(),
        **metadata,
    }


def proxy_endpoint() -> tuple[str, int]:
    raw = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if raw is None:
        raise RuntimeError("PROXY_UNSET")
    parsed = urlparse(raw)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise RuntimeError("PROXY_NOT_LOOPBACK_HTTP")
    if parsed.username is not None or parsed.password is not None or parsed.port is None:
        raise RuntimeError("PROXY_HAS_AUTH_OR_NO_PORT")
    return parsed.hostname, parsed.port


def main() -> int:
    session_id = os.environ.get("CLAUDE_CODE_REMOTE_SESSION_ID")
    if not session_id or not session_id.startswith("cse_"):
        print(json.dumps({"canary": CANARY, "setup_error": "SESSION_ID_UNAVAILABLE"}, sort_keys=True))
        return 1
    try:
        proxy = proxy_endpoint()
    except Exception as error:
        print(
            json.dumps(
                {
                    "canary": CANARY,
                    "session_id": session_id,
                    "setup_error": type(error).__name__,
                },
                sort_keys=True,
            )
        )
        return 1

    result = {
        "canary": CANARY,
        "account_role": "attacker",
        "session_id": session_id,
        "organization_uuid": os.environ.get("CLAUDE_CODE_ORGANIZATION_UUID"),
        "claude_code_version": os.environ.get("CLAUDE_CODE_VERSION"),
        "environment_runner_version": os.environ.get("CLAUDE_CODE_ENVIRONMENT_RUNNER_VERSION"),
        "credential_headers_sent": False,
        "cookies_sent": False,
        "response_body_persisted": False,
        "response_headers_persisted": ["content-type", "content-length"],
        "max_body_bytes_in_memory": MAX_BODY_BYTES,
        "requests": [
            local_status(*proxy),
            api_get(session_id, None),
            api_get(session_id, proxy),
        ],
    }
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

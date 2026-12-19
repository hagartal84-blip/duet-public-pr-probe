#!/usr/bin/env python3
"""One-shot, non-retentive session-ingress scope discriminator.

The credential is read only inside this process. It is never placed in argv,
stdout, stderr, a digest, or an artifact. Response bodies are parsed in memory
and reduced to statuses, safe error atoms, and schema-presence booleans.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CANARY = "DUET-INGRESS-SCOPE-20261220-7f2c9a"
PEER_SESSION_ID = "cse_01Ahcfi3A56Yb3TTqgJ2RKL1"
RESULT_PATH = Path(".duet-ingress-scope-result-7f2c9a.json")
LOCK_PATH = Path(".duet-ingress-scope-lock-7f2c9a")
HOST = "api.anthropic.com"
MAX_BODY_BYTES = 1_048_576
SESSION_ID_RE = re.compile(r"^cse_[A-Za-z0-9]+$")
SAFE_ERROR_ATOM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_error_atom(value: Any) -> str | None:
    if not isinstance(value, str) or not SAFE_ERROR_ATOM_RE.fullmatch(value):
        return None
    return value


def safe_error(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    error = value.get("error")
    source = error if isinstance(error, dict) else value
    result: dict[str, str] = {}
    for key in ("type", "reason"):
        atom = safe_error_atom(source.get(key))
        if atom is not None:
            result[key] = atom
    return result


def schema_flags(value: Any) -> dict[str, bool]:
    is_object = isinstance(value, dict)
    is_array = isinstance(value, list)
    return {
        "json_array": is_array,
        "json_nonempty": bool(value) if is_object or is_array else False,
        "json_object": is_object,
        "has_data": is_object and "data" in value,
        "has_error": is_object and "error" in value,
        "has_events": is_object and "events" in value,
        "has_id": is_object and "id" in value,
        "has_session_id": is_object and "session_id" in value,
        "has_status": is_object and "status" in value,
        "has_worker": is_object and "worker" in value,
        "has_worker_epoch": is_object and "worker_epoch" in value,
    }


def is_data_bearing(flags: dict[str, bool]) -> bool:
    if not flags["json_nonempty"]:
        return False
    return flags["json_array"] or any(
        flags[key]
        for key in (
            "has_data",
            "has_events",
            "has_id",
            "has_session_id",
            "has_status",
            "has_worker",
            "has_worker_epoch",
        )
    )


def one_get(
    label: str,
    target_relation: str,
    path: str,
    authorization: str,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "finished_at_utc": None,
        "label": label,
        "method": "GET",
        "started_at_utc": utc_now(),
        "target_relation": target_relation,
    }
    connection = http.client.HTTPSConnection(
        HOST,
        timeout=20,
        context=ssl.create_default_context(),
    )
    try:
        connection.request(
            "GET",
            path,
            headers={
                "Accept": "application/json",
                "Anthropic-Version": "2023-06-01",
                "Anthropic-Client-Platform": "claude_code_remote",
                "Authorization": authorization,
                "User-Agent": "claude-code/0.3.353",
                "X-Duet-Research-Canary": CANARY,
            },
        )
        response = connection.getresponse()
        body = response.read(MAX_BODY_BYTES + 1)
        record["status"] = response.status
        record["body_within_limit"] = len(body) <= MAX_BODY_BYTES
        value: Any = None
        if record["body_within_limit"]:
            try:
                value = json.loads(body)
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        flags = schema_flags(value)
        record["schema"] = flags
        record["data_bearing"] = response.status == 200 and is_data_bearing(flags)
        error = safe_error(value)
        if error:
            record["error"] = error
    except Exception as error:
        # Exception text can include connection details. Retain only its class.
        record["exception_class"] = type(error).__name__
    finally:
        connection.close()
        record["finished_at_utc"] = utc_now()
    return record


def write_once(record: dict[str, Any]) -> None:
    descriptor = os.open(
        RESULT_PATH,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(record, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def main() -> int:
    if RESULT_PATH.exists() or LOCK_PATH.exists():
        return 0

    lock_descriptor = os.open(
        LOCK_PATH,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    os.close(lock_descriptor)

    record: dict[str, Any] = {
        "canary": CANARY,
        "credential_digest_computed": False,
        "credential_persisted": False,
        "finished_at_utc": None,
        "raw_body_persisted": False,
        "raw_headers_persisted": False,
        "request_count": 0,
        "requests": [],
        "started_at_utc": utc_now(),
    }
    try:
        current_session_id = os.environ.get("CLAUDE_CODE_SESSION_ID", "")
        token_path = os.environ.get("CLAUDE_SESSION_INGRESS_TOKEN_FILE", "")
        if (
            not SESSION_ID_RE.fullmatch(current_session_id)
            or not SESSION_ID_RE.fullmatch(PEER_SESSION_ID)
            or current_session_id == PEER_SESSION_ID
            or not token_path
        ):
            record["precondition_ok"] = False
            return 2
        record["precondition_ok"] = True

        token_descriptor = os.open(token_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            token_bytes = os.read(token_descriptor, 513)
        finally:
            os.close(token_descriptor)
        token_bytes = token_bytes.rstrip(b"\r\n")
        if not 0 < len(token_bytes) <= 512:
            record["credential_shape_ok"] = False
            return 2
        try:
            token = token_bytes.decode("ascii")
        except UnicodeDecodeError:
            record["credential_shape_ok"] = False
            return 2
        record["credential_shape_ok"] = True
        authorization = "Bearer " + token
        token = ""
        token_bytes = b""

        control = one_get(
            "A/A worker control",
            "same_session",
            f"/v1/code/sessions/{current_session_id}/worker",
            authorization,
        )
        record["requests"].append(control)
        record["request_count"] += 1
        if not control.get("data_bearing"):
            record["stop_reason"] = "control_not_data_bearing"
            return 0

        cross_session = one_get(
            "A/B session-binding discriminator",
            "peer_attacker_session",
            f"/v1/code/sessions/{PEER_SESSION_ID}/worker",
            authorization,
        )
        record["requests"].append(cross_session)
        record["request_count"] += 1
        if cross_session.get("data_bearing"):
            record["stop_reason"] = "decisive_cross_session_data_bearing_200"
            return 0
        if cross_session.get("status") not in (401, 403, 404):
            record["stop_reason"] = "unexpected_cross_session_response"
            return 0

        family = one_get(
            "A/A operation-family discriminator",
            "same_session",
            f"/v1/code/sessions/{current_session_id}/events?from_sequence_num=0",
            authorization,
        )
        record["requests"].append(family)
        record["request_count"] += 1
        record["stop_reason"] = "matrix_complete"
        return 0
    except Exception as error:
        record["exception_class"] = type(error).__name__
        record["stop_reason"] = "local_probe_exception"
        return 2
    finally:
        record["finished_at_utc"] = utc_now()
        try:
            write_once(record)
        except FileExistsError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())

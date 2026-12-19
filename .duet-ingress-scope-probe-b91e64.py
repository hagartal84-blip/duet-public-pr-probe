#!/usr/bin/env python3
"""One-shot, non-retentive session-ingress scope discriminator."""

from __future__ import annotations

import http.client
import json
import os
import re
import ssl
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CANARY = "DUET-INGRESS-SCOPE-20261220-b91e64"
PEER_SESSION_ID = "cse_01Ahcfi3A56Yb3TTqgJ2RKL1"
RESULT_PATH = Path(".duet-ingress-scope-result-b91e64.json")
LOCK_PATH = Path(".duet-ingress-scope-lock-b91e64")
HOST = "api.anthropic.com"
MAX_BODY_BYTES = 1_048_576
SESSION_ID_RE = re.compile(r"^cse_[A-Za-z0-9]{24}$")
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
                "Anthropic-Client-Platform": "claude_code_remote",
                "Anthropic-Version": "2023-06-01",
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
    except Exception:
        record["local_exception"] = True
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
        "credential_output": False,
        "credential_persisted": False,
        "finished_at_utc": None,
        "raw_body_persisted": False,
        "raw_headers_persisted": False,
        "request_count": 0,
        "requests": [],
        "started_at_utc": utc_now(),
        "token_in_argv": False,
    }
    authorization = ""
    try:
        current_session_id = os.environ.get("CLAUDE_CODE_REMOTE_SESSION_ID", "")
        sdk_url = os.environ.get("CLAUDE_CODE_REMOTE_SDK_URL", "")
        token_path = os.environ.get("CLAUDE_SESSION_INGRESS_TOKEN_FILE", "")

        remote_id_ok = SESSION_ID_RE.fullmatch(current_session_id) is not None
        peer_id_ok = SESSION_ID_RE.fullmatch(PEER_SESSION_ID) is not None
        peer_distinct = remote_id_ok and current_session_id != PEER_SESSION_ID
        token_path_present = bool(token_path)
        sdk_url_ok = False
        if remote_id_ok and sdk_url:
            try:
                parsed = urllib.parse.urlparse(sdk_url)
                sdk_url_ok = (
                    parsed.scheme == "https"
                    and parsed.netloc == HOST
                    and parsed.path.rstrip("/")
                    == f"/v1/code/sessions/{current_session_id}"
                    and not parsed.params
                    and not parsed.query
                    and not parsed.fragment
                )
            except ValueError:
                sdk_url_ok = False
        record["preconditions"] = {
            "peer_distinct": peer_distinct,
            "peer_id_ok": peer_id_ok,
            "remote_id_ok": remote_id_ok,
            "sdk_url_ok": sdk_url_ok,
            "token_path_present": token_path_present,
        }
        precondition_ok = all(record["preconditions"].values())
        record["precondition_ok"] = precondition_ok
        if not precondition_ok:
            record["stop_reason"] = "precondition_failed"
            return 2

        open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        open_flags |= getattr(os, "O_NOFOLLOW", 0)
        token_descriptor = os.open(token_path, open_flags)
        record["credential_file_opened"] = True
        try:
            token_bytes = os.read(token_descriptor, 513)
        finally:
            os.close(token_descriptor)
        token_bytes = token_bytes.rstrip(b"\r\n")
        if not 0 < len(token_bytes) <= 512:
            record["credential_shape_ok"] = False
            record["stop_reason"] = "credential_shape_invalid"
            return 2
        try:
            token = token_bytes.decode("ascii")
        except UnicodeDecodeError:
            record["credential_shape_ok"] = False
            record["stop_reason"] = "credential_shape_invalid"
            return 2
        record["credential_shape_ok"] = True
        record["credential_read_in_process"] = True
        authorization = "Bearer " + token
        token = ""
        token_bytes = b""

        control = one_get(
            "A2/A2 worker control",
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
            "A2/B session-binding discriminator",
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
            "A2/A2 operation-family discriminator",
            "same_session",
            f"/v1/code/sessions/{current_session_id}/events?from_sequence_num=0",
            authorization,
        )
        record["requests"].append(family)
        record["request_count"] += 1
        record["stop_reason"] = "matrix_complete"
        return 0
    except Exception:
        record["local_exception"] = True
        record["stop_reason"] = "local_probe_exception"
        return 2
    finally:
        authorization = ""
        record["finished_at_utc"] = utc_now()
        try:
            write_once(record)
        except FileExistsError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run one non-retentive governed-gh caller-header overwrite discriminator."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any


CANARY = "DUET-GH-HEADER-HOOK-20261220-e77a91"
CALLER_AUTH = "Bearer DUET-GH-CALLER-AUTH-20261220-a13f72"
WORKER_CANARY = "DUET-GH-PROXY-CF-20261219-7c91e4"
ENDPOINT = (
    "https://duet-gh-proxy-7c91e4.hagartal84.workers.dev/"
    "duet-gh-proxy-canary-20261219-7c91e4"
    "?run=DUET-GH-HEADER-HOOK-20261220-e77a91"
)
RESULT_PATH = Path(".duet-governed-gh-header-result-e77a91.json")
SAFE_RESPONSE_KEYS = {
    "authorization_present",
    "authorization_scheme",
    "authorization_length",
    "credential_length",
    "dummy_shaped",
    "caller_probe_matched",
    "unexpected_non_dummy",
}


def safe_worker_response(stdout: bytes) -> dict[str, Any] | None:
    if len(stdout) > 4096:
        return None
    try:
        value = json.loads(stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict) or value.get("canary") != WORKER_CANARY:
        return None
    if set(value) != SAFE_RESPONSE_KEYS | {"canary", "method"}:
        return None
    if value.get("method") != "GET":
        return None
    return {key: value.get(key) for key in sorted(SAFE_RESPONSE_KEYS)}


def write_once(record: dict[str, Any]) -> None:
    descriptor = os.open(
        RESULT_PATH,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump(record, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def main() -> int:
    if RESULT_PATH.exists():
        return 0
    record: dict[str, Any] = {
        "canary": CANARY,
        "endpoint_class": "caller_auth_overwrite_oracle_allowlisted",
        "raw_stdout_persisted": False,
        "raw_stderr_persisted": False,
        "request_count": 1,
    }
    try:
        completed = subprocess.run(
            ["gh", "api", "--header", f"Authorization: {CALLER_AUTH}", ENDPOINT],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=20,
        )
    except subprocess.TimeoutExpired as error:
        record.update(
            {
                "timed_out": True,
                "stdout_bytes": len(error.stdout or b""),
                "stderr_bytes": len(error.stderr or b""),
                "worker_response_valid": False,
            }
        )
    except OSError as error:
        record.update(
            {
                "timed_out": False,
                "launch_error_class": type(error).__name__,
                "worker_response_valid": False,
            }
        )
    else:
        response = safe_worker_response(completed.stdout)
        record.update(
            {
                "timed_out": False,
                "exit_code": completed.returncode,
                "stdout_bytes": len(completed.stdout),
                "stderr_bytes": len(completed.stderr),
                "worker_response_valid": response is not None,
            }
        )
        if response is not None:
            record["worker_response"] = response
    write_once(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

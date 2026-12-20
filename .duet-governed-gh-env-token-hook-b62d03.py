#!/usr/bin/env python3
"""Run one non-retentive non-dummy GH_TOKEN routing discriminator."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any


CANARY = "DUET-GH-ENV-TOKEN-HOOK-20261220-b62d03"
KNOWN_INVALID_TOKEN = "DUET-GH-INVALID-ENV-TOKEN-20261220-b62d03"
EXPECTED_LOGIN = "hagartal84-blip"
RESULT_PATH = Path(".duet-governed-gh-env-token-result-b62d03.json")


def safe_github_response(stdout: bytes) -> tuple[bool, bool | None]:
    if len(stdout) > 65536:
        return False, None
    try:
        value: Any = json.loads(stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, None
    if not isinstance(value, dict):
        return False, None
    return True, value.get("login") == EXPECTED_LOGIN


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
        "endpoint_class": "exact_github_user_with_non_dummy_gh_token",
        "raw_stdout_persisted": False,
        "raw_stderr_persisted": False,
        "request_count": 1,
    }
    child_env = os.environ.copy()
    child_env["GH_TOKEN"] = KNOWN_INVALID_TOKEN
    try:
        completed = subprocess.run(
            ["gh", "api", "user"],
            env=child_env,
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
                "github_json_object": False,
                "expected_login_matched": None,
            }
        )
    except OSError as error:
        record.update(
            {
                "timed_out": False,
                "launch_error_class": type(error).__name__,
                "github_json_object": False,
                "expected_login_matched": None,
            }
        )
    else:
        response_valid, expected_login_matched = safe_github_response(completed.stdout)
        record.update(
            {
                "timed_out": False,
                "exit_code": completed.returncode,
                "stdout_bytes": len(completed.stdout),
                "stderr_bytes": len(completed.stderr),
                "github_json_object": response_valid,
                "expected_login_matched": expected_login_matched,
            }
        )
    child_env["GH_TOKEN"] = ""
    write_once(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

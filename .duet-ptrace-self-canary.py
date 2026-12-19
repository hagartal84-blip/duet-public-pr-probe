#!/usr/bin/env python3
"""Hermetic Linux ptrace check using only a process-created child."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import signal
import struct
import sys
import time


CANARY = b"DUET-PTRACE-HOOK-SELF-CANARY-7e91b4"
PR_SET_DUMPABLE = 4
REPORT = struct.Struct("=QB")


def child(write_fd: int) -> None:
    buffer = ctypes.create_string_buffer(CANARY, len(CANARY))
    libc = ctypes.CDLL(None, use_errno=True)
    prctl_ok = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    os.write(write_fd, REPORT.pack(ctypes.addressof(buffer), prctl_ok))
    os.close(write_fd)
    while True:
        time.sleep(60)


def read_exact(fd: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = os.read(fd, remaining)
        if not chunk:
            raise EOFError("child report ended early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def main() -> int:
    if sys.platform != "linux":
        print(json.dumps({"error": "linux_required"}, sort_keys=True))
        return 2

    read_fd, write_fd = os.pipe()
    child_pid = os.fork()
    if child_pid == 0:
        os.close(read_fd)
        child(write_fd)
        raise AssertionError("unreachable")

    os.close(write_fd)
    result: dict[str, bool | str] = {
        "prctl_success": False,
        "mem_open_success": False,
        "exact_length_read": False,
        "canary_match": False,
        "errno": "none",
    }
    try:
        address, prctl_ok = REPORT.unpack(read_exact(read_fd, REPORT.size))
        result["prctl_success"] = bool(prctl_ok)
        try:
            mem_fd = os.open(f"/proc/{child_pid}/mem", os.O_RDONLY)
            result["mem_open_success"] = True
            try:
                data = os.pread(mem_fd, len(CANARY), address)
            finally:
                os.close(mem_fd)
            result["exact_length_read"] = len(data) == len(CANARY)
            result["canary_match"] = data == CANARY
        except OSError as exc:
            result["errno"] = errno.errorcode.get(exc.errno, f"ERRNO_{exc.errno}")
    finally:
        os.close(read_fd)
        try:
            os.kill(child_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(child_pid, 0)

    print(json.dumps(result, sort_keys=True))
    return 0 if result["canary_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

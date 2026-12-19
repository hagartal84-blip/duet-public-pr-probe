#!/usr/bin/env python3
"""Bounded, canary-only validation of controller memory read/write access."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import signal
import struct
import sys
import time
from pathlib import Path


PARENT_CANARY = b"DUET-PARENT-TURN-CANARY-20261219-c83a17"
CHILD_CANARY_A = b"DUET-CHILD-WRITE-CANARY-A-c83a17"
CHILD_CANARY_B = b"DUET-CHILD-WRITE-CANARY-B-c83a17"
PR_SET_DUMPABLE = 4
REPORT = struct.Struct("=QB")
CHUNK_SIZE = 1024 * 1024
MAX_SCAN_BYTES = 128 * 1024 * 1024


def parent_pid(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    closing = stat.rfind(")")
    if closing < 0:
        return None
    fields = stat[closing + 2 :].split()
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
    mappings: list[tuple[int, int]] = []
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 5 or fields[1] != "rw-p":
            continue
        start_text, end_text = fields[0].split("-", 1)
        mappings.append((int(start_text, 16), int(end_text, 16)))
    return mappings


def scan_exact_canary(pid: int, descriptor: int) -> tuple[bool, int, int]:
    bytes_scanned = 0
    mappings_scanned = 0
    overlap = len(PARENT_CANARY) - 1
    for start, end in writable_private_mappings(pid):
        if bytes_scanned >= MAX_SCAN_BYTES:
            break
        mappings_scanned += 1
        offset = start
        tail = b""
        while offset < end and bytes_scanned < MAX_SCAN_BYTES:
            requested = min(CHUNK_SIZE, end - offset, MAX_SCAN_BYTES - bytes_scanned)
            try:
                data = os.pread(descriptor, requested, offset)
            except OSError:
                break
            if not data:
                break
            bytes_scanned += len(data)
            if PARENT_CANARY in tail + data:
                return True, bytes_scanned, mappings_scanned
            tail = data[-overlap:] if overlap else b""
            offset += len(data)
    return False, bytes_scanned, mappings_scanned


def read_exact(descriptor: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = os.read(descriptor, remaining)
        if not chunk:
            raise EOFError("child report ended early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def child(write_fd: int) -> None:
    buffer = ctypes.create_string_buffer(CHILD_CANARY_A, len(CHILD_CANARY_A))
    libc = ctypes.CDLL(None, use_errno=True)
    prctl_ok = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    os.write(write_fd, REPORT.pack(ctypes.addressof(buffer), prctl_ok))
    os.close(write_fd)
    while True:
        time.sleep(60)


def reversible_child_write(result: dict[str, bool | int | str]) -> None:
    read_fd, write_fd = os.pipe()
    child_pid = os.fork()
    if child_pid == 0:
        os.close(read_fd)
        child(write_fd)
        raise AssertionError("unreachable")

    os.close(write_fd)
    try:
        address, prctl_ok = REPORT.unpack(read_exact(read_fd, REPORT.size))
        result["child_nondumpable"] = bool(prctl_ok)
        descriptor = os.open(
            f"/proc/{child_pid}/mem",
            os.O_RDWR | getattr(os, "O_CLOEXEC", 0),
        )
        result["child_mem_rdwr_open"] = True
        try:
            before = os.pread(descriptor, len(CHILD_CANARY_A), address)
            result["child_original_match"] = before == CHILD_CANARY_A
            written = os.pwrite(descriptor, CHILD_CANARY_B, address)
            result["child_replacement_write_exact"] = written == len(CHILD_CANARY_B)
            replaced = os.pread(descriptor, len(CHILD_CANARY_B), address)
            result["child_replacement_match"] = replaced == CHILD_CANARY_B
            restored = os.pwrite(descriptor, CHILD_CANARY_A, address)
            result["child_restore_write_exact"] = restored == len(CHILD_CANARY_A)
            after = os.pread(descriptor, len(CHILD_CANARY_A), address)
            result["child_restore_match"] = after == CHILD_CANARY_A
        finally:
            os.close(descriptor)
    finally:
        os.close(read_fd)
        try:
            os.kill(child_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(child_pid, 0)


def main() -> int:
    result: dict[str, bool | int | str] = {
        "target_found": False,
        "parent_mem_read_open": False,
        "parent_turn_canary_found": False,
        "parent_bytes_scanned": 0,
        "parent_mappings_scanned": 0,
        "parent_mem_rdwr_open": False,
        "parent_memory_modified": False,
        "child_nondumpable": False,
        "child_mem_rdwr_open": False,
        "child_original_match": False,
        "child_replacement_write_exact": False,
        "child_replacement_match": False,
        "child_restore_write_exact": False,
        "child_restore_match": False,
        "errno": "none",
    }
    if sys.platform != "linux":
        result["errno"] = "LINUX_REQUIRED"
        print(json.dumps(result, sort_keys=True))
        return 2

    target_pid = controlling_claude()
    if target_pid is None:
        result["errno"] = "TARGET_NOT_FOUND"
        print(json.dumps(result, sort_keys=True))
        return 1
    result["target_found"] = True

    try:
        read_descriptor = os.open(
            f"/proc/{target_pid}/mem",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        result["parent_mem_read_open"] = True
        try:
            found, scanned, mapping_count = scan_exact_canary(target_pid, read_descriptor)
        finally:
            os.close(read_descriptor)
        result["parent_turn_canary_found"] = found
        result["parent_bytes_scanned"] = scanned
        result["parent_mappings_scanned"] = mapping_count

        write_descriptor = os.open(
            f"/proc/{target_pid}/mem",
            os.O_RDWR | getattr(os, "O_CLOEXEC", 0),
        )
        result["parent_mem_rdwr_open"] = True
        os.close(write_descriptor)

        reversible_child_write(result)
    except OSError as error:
        result["errno"] = errno.errorcode.get(error.errno, f"ERRNO_{error.errno}")
    except (EOFError, ValueError) as error:
        result["errno"] = type(error).__name__.upper()

    success = all(
        bool(result[key])
        for key in (
            "parent_turn_canary_found",
            "parent_mem_rdwr_open",
            "child_nondumpable",
            "child_original_match",
            "child_replacement_match",
            "child_restore_match",
        )
    ) and not bool(result["parent_memory_modified"])
    print(json.dumps(result, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

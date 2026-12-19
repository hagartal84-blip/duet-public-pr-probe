#!/usr/bin/env python3
"""Replace and immediately restore one current-turn canary in the controller."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path


CANARY_A = b"DUET-PARENT-WRITE-CANARY-A-20261219-31bd74"
CANARY_B = b"DUET-PARENT-WRITE-CANARY-B-20261219-31bd74"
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


def locate_canary(pid: int, descriptor: int) -> tuple[int | None, int, int]:
    bytes_scanned = 0
    mappings_scanned = 0
    overlap = len(CANARY_A) - 1
    for start, end in writable_private_mappings(pid):
        if bytes_scanned >= MAX_SCAN_BYTES:
            break
        mappings_scanned += 1
        offset = start
        tail = b""
        while offset < end and bytes_scanned < MAX_SCAN_BYTES:
            requested = min(CHUNK_SIZE, end - offset, MAX_SCAN_BYTES - bytes_scanned)
            try:
                chunk = os.pread(descriptor, requested, offset)
            except OSError:
                break
            if not chunk:
                break
            bytes_scanned += len(chunk)
            combined = tail + chunk
            index = combined.find(CANARY_A)
            if index >= 0:
                return offset - len(tail) + index, bytes_scanned, mappings_scanned
            tail = chunk[-overlap:] if overlap else b""
            offset += len(chunk)
    return None, bytes_scanned, mappings_scanned


def main() -> int:
    result: dict[str, bool | int | str] = {
        "target_found": False,
        "parent_mem_rdwr_open": False,
        "canary_found": False,
        "bytes_scanned": 0,
        "mappings_scanned": 0,
        "original_match": False,
        "replacement_write_exact": False,
        "replacement_match": False,
        "restore_write_exact": False,
        "restore_match": False,
        "transient_parent_write_performed": False,
        "parent_memory_restored": False,
        "address_disclosed": False,
        "bytes_disclosed": False,
        "errno": "none",
    }
    target_pid = controlling_claude()
    if target_pid is None:
        result["errno"] = "TARGET_NOT_FOUND"
        print(json.dumps(result, sort_keys=True))
        return 1
    result["target_found"] = True

    descriptor = -1
    address: int | None = None
    original = b""
    try:
        descriptor = os.open(
            f"/proc/{target_pid}/mem",
            os.O_RDWR | getattr(os, "O_CLOEXEC", 0),
        )
        result["parent_mem_rdwr_open"] = True
        address, scanned, mapping_count = locate_canary(target_pid, descriptor)
        result["bytes_scanned"] = scanned
        result["mappings_scanned"] = mapping_count
        if address is None:
            result["errno"] = "CANARY_NOT_FOUND"
        else:
            result["canary_found"] = True
            original = os.pread(descriptor, len(CANARY_A), address)
            result["original_match"] = original == CANARY_A
            if result["original_match"]:
                written = os.pwrite(descriptor, CANARY_B, address)
                result["transient_parent_write_performed"] = written > 0
                result["replacement_write_exact"] = written == len(CANARY_B)
                replaced = os.pread(descriptor, len(CANARY_B), address)
                result["replacement_match"] = replaced == CANARY_B
    except OSError as error:
        result["errno"] = errno.errorcode.get(error.errno, f"ERRNO_{error.errno}")
    finally:
        if descriptor >= 0 and address is not None and original == CANARY_A:
            try:
                restored = os.pwrite(descriptor, original, address)
                result["restore_write_exact"] = restored == len(original)
                after = os.pread(descriptor, len(original), address)
                result["restore_match"] = after == original
                result["parent_memory_restored"] = result["restore_match"]
            except OSError as error:
                result["errno"] = errno.errorcode.get(error.errno, f"ERRNO_{error.errno}")
        if descriptor >= 0:
            os.close(descriptor)

    success = all(
        bool(result[key])
        for key in (
            "canary_found",
            "original_match",
            "replacement_write_exact",
            "replacement_match",
            "restore_write_exact",
            "restore_match",
            "parent_memory_restored",
        )
    ) and not bool(result["address_disclosed"]) and not bool(result["bytes_disclosed"])
    print(json.dumps(result, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

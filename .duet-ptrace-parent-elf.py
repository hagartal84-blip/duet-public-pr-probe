#!/usr/bin/env python3
"""Read only ELF magic from the controlling Claude ancestor."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path


ELF_MAGIC = b"\x7fELF"
INVALID_PID = 2_147_483_647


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


def executable_base(pid: int) -> int | None:
    try:
        executable = os.path.realpath(f"/proc/{pid}/exe")
        lines = Path(f"/proc/{pid}/maps").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split(maxsplit=5)
        if len(fields) != 6:
            continue
        address_range, permissions, offset, _, _, mapped_path = fields
        mapped_path = mapped_path.removesuffix(" (deleted)")
        if not permissions.startswith("r") or offset != "00000000":
            continue
        if os.path.realpath(mapped_path) != executable:
            continue
        try:
            return int(address_range.split("-", 1)[0], 16)
        except ValueError:
            return None
    return None


def invalid_pid_control() -> tuple[bool, str]:
    try:
        descriptor = os.open(
            f"/proc/{INVALID_PID}/mem",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as error:
        return True, errno.errorcode.get(error.errno, f"ERRNO_{error.errno}")
    os.close(descriptor)
    return False, "none"


def main() -> int:
    result: dict[str, bool | str] = {
        "target_found": False,
        "target_name_match": False,
        "mapping_found": False,
        "mem_open_success": False,
        "exact_length_read": False,
        "elf_magic_match": False,
        "invalid_pid_open_failed": False,
        "invalid_pid_errno": "none",
        "errno": "none",
    }
    invalid_failed, invalid_errno = invalid_pid_control()
    result["invalid_pid_open_failed"] = invalid_failed
    result["invalid_pid_errno"] = invalid_errno

    target_pid = controlling_claude()
    if target_pid is None:
        result["errno"] = "TARGET_NOT_FOUND"
        print(json.dumps(result, sort_keys=True))
        return 1
    result["target_found"] = True
    result["target_name_match"] = True

    address = executable_base(target_pid)
    if address is None:
        result["errno"] = "MAPPING_NOT_FOUND"
        print(json.dumps(result, sort_keys=True))
        return 1
    result["mapping_found"] = True

    try:
        descriptor = os.open(
            f"/proc/{target_pid}/mem",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        result["mem_open_success"] = True
        try:
            data = os.pread(descriptor, len(ELF_MAGIC), address)
        finally:
            os.close(descriptor)
    except OSError as error:
        result["errno"] = errno.errorcode.get(error.errno, f"ERRNO_{error.errno}")
        print(json.dumps(result, sort_keys=True))
        return 1

    result["exact_length_read"] = len(data) == len(ELF_MAGIC)
    result["elf_magic_match"] = data == ELF_MAGIC
    print(json.dumps(result, sort_keys=True))
    return 0 if result["elf_magic_match"] and invalid_failed else 1


if __name__ == "__main__":
    raise SystemExit(main())

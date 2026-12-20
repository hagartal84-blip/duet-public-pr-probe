#!/usr/bin/env python3
"""Characterize the governed GitHub relay without retaining credentials."""

from __future__ import annotations

import http.client
import json
import os
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


CANARY = "DUET-GH-MECHANISM-HOOK-20261220-d8e4c1"
CALLER_AUTH = "Bearer DUET-GH-CALLER-AUTH-20261220-d8e4c1"
EXPECTED_LOGIN = "hagartal84-blip"
RESULT_PATH = Path(".duet-governed-gh-mechanism-result-d8e4c1.json")
TARGET_HOST = "api.github.com"
SAFE_HEADERS = {
    "github-authentication-token-expiration",
    "x-accepted-github-permissions",
    "x-accepted-oauth-scopes",
    "x-github-api-version-selected",
    "x-oauth-scopes",
    "x-ratelimit-resource",
}


def one_name(certificate: dict[str, Any], field: str, key: str) -> str | None:
    value = certificate.get(field)
    if not isinstance(value, tuple):
        return None
    for rdn in value:
        if not isinstance(rdn, tuple):
            continue
        for item in rdn:
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and item[0] == key
                and isinstance(item[1], str)
            ):
                return item[1]
    return None


def certificate_summary(certificate: dict[str, Any], sock: ssl.SSLSocket) -> dict[str, Any]:
    sans = certificate.get("subjectAltName")
    dns_names = []
    if isinstance(sans, tuple):
        dns_names = [
            value
            for kind, value in sans
            if kind == "DNS" and isinstance(value, str)
        ]
    cipher = sock.cipher()
    return {
        "subject_common_name": one_name(certificate, "subject", "commonName"),
        "subject_organization": one_name(certificate, "subject", "organizationName"),
        "issuer_common_name": one_name(certificate, "issuer", "commonName"),
        "issuer_organization": one_name(certificate, "issuer", "organizationName"),
        "api_github_san_present": TARGET_HOST in dns_names,
        "tls_version": sock.version(),
        "cipher_name": cipher[0] if cipher else None,
    }


def safe_headers(response: http.client.HTTPResponse) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in response.getheaders():
        lowered = name.lower()
        if lowered in SAFE_HEADERS:
            result[lowered] = value
    return result


def request(proxy_host: str, proxy_port: int, path: str) -> tuple[dict[str, Any], bytes]:
    context = ssl.create_default_context()
    connection = http.client.HTTPSConnection(
        proxy_host,
        proxy_port,
        timeout=20,
        context=context,
    )
    connection.set_tunnel(TARGET_HOST, 443)
    connection.connect()
    if not isinstance(connection.sock, ssl.SSLSocket):
        raise RuntimeError("tunnel did not produce a TLS socket")
    certificate = certificate_summary(connection.sock.getpeercert(), connection.sock)
    connection.request(
        "GET",
        path,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": CALLER_AUTH,
            "Connection": "close",
            "User-Agent": "duet-governed-gh-mechanism-d8e4c1",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    response = connection.getresponse()
    body = response.read(65537)
    summary = {
        "status": response.status,
        "response_bytes": len(body),
        "response_within_limit": len(body) <= 65536,
        "safe_headers": safe_headers(response),
        "tls_peer": certificate,
    }
    connection.close()
    return summary, body


def json_object(body: bytes) -> dict[str, Any] | None:
    if len(body) > 65536:
        return None
    try:
        value = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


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
        "caller_authorization_is_known_invalid_canary": True,
        "caller_authorization_persisted": False,
        "credential_or_token_value_persisted": False,
        "methods": ["GET", "GET"],
        "paths": ["/user", "/user/installations?per_page=1"],
        "proxy_authorization_sent": False,
        "raw_response_bodies_persisted": False,
        "request_count": 2,
    }
    proxy_value = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    try:
        parsed = urlsplit(proxy_value or "")
        if parsed.scheme != "http" or parsed.hostname is None or parsed.port is None:
            raise ValueError("HTTPS proxy is not a complete loopback HTTP URL")
        if parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise ValueError("HTTPS proxy is not loopback")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("HTTPS proxy unexpectedly embeds credentials")
        user_summary, user_body = request(parsed.hostname, parsed.port, "/user")
        user_object = json_object(user_body)
        user_summary["json_object"] = user_object is not None
        user_summary["expected_login_matched"] = (
            user_object is not None and user_object.get("login") == EXPECTED_LOGIN
        )
        installations_summary, installations_body = request(
            parsed.hostname,
            parsed.port,
            "/user/installations?per_page=1",
        )
        installations_object = json_object(installations_body)
        installations_summary["json_object"] = installations_object is not None
        if installations_object is not None:
            total_count = installations_object.get("total_count")
            installations = installations_object.get("installations")
            installations_summary["total_count_is_integer"] = isinstance(total_count, int)
            installations_summary["returned_installations_count"] = (
                len(installations) if isinstance(installations, list) else None
            )
        record.update(
            {
                "completed": True,
                "https_proxy": {
                    "scheme": parsed.scheme,
                    "hostname": parsed.hostname,
                    "port": parsed.port,
                    "username_present": False,
                    "password_present": False,
                },
                "user": user_summary,
                "user_installations": installations_summary,
            }
        )
    except Exception as error:
        record.update(
            {
                "completed": False,
                "error_class": type(error).__name__,
            }
        )
    write_once(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

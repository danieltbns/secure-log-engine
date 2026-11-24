"""Module 2 : Pipeline fonctionnel (filter, map, lambda) et match-case."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any


def normalize_entry(entry: Any) -> Any:
    """Normalise un enregistrement parsé (chaînes, casse, métadonnées)."""
    if isinstance(entry, str):
        cleaned = " ".join(entry.strip().split())
        return f"[RAW] {cleaned}"

    if isinstance(entry, dict):
        normalized = dict(entry)
        level = str(normalized.get("level", "INFO")).strip().upper()
        ip = str(normalized.get("ip", "0.0.0.0")).strip()
        user = str(normalized.get("user", "anonymous")).strip().lower()
        normalized["level"] = level
        normalized["ip"] = ip
        normalized["user"] = user

        conn = normalized.get("connection")
        if isinstance(conn, tuple) and len(conn) == 3:
            c_ip, c_port, c_proto = conn
            try:
                port_num = int(c_port)
            except (ValueError, TypeError):
                port_num = 0
            normalized["connection"] = (
                str(c_ip).strip(),
                port_num,
                str(c_proto).strip().upper(),
            )

        normalized["summary"] = f"{level} | {ip} | user={user}"
        return normalized

    return entry


def route_entry(entry: Any) -> dict[str, Any]:
    """Route un enregistrement via Structural Pattern Matching."""
    match entry:
        case {
            "level": "ERROR" | "CRITICAL",
            "ip": str(ip),
            "user": str(user),
        } as log_dict:
            return {
                "kind": "alert_log",
                "is_error": True,
                "ip": ip,
                "user": user,
                "level": log_dict["level"],
                "raw": log_dict,
            }
        case {
            "level": str(level),
            "ip": str(ip),
            "user": str(user),
        } as log_dict:
            return {
                "kind": "standard_log",
                "is_error": False,
                "ip": ip,
                "user": user,
                "level": level,
                "raw": log_dict,
            }
        case (str(ip), int(port), str(proto)):
            return {
                "kind": "connection_tuple",
                "is_error": proto.upper() == "SSH" and port == 22,
                "ip": ip,
                "user": "unknown",
                "level": "WARNING" if proto.upper() == "SSH" else "INFO",
                "raw": (ip, port, proto.upper()),
            }
        case str(raw_text):
            upper_text = raw_text.upper()
            return {
                "kind": "raw_text",
                "is_error": (
                    "CORRUPTED" in upper_text or "FAIL" in upper_text
                ),
                "ip": "0.0.0.0",
                "user": "unknown",
                "level": "WARNING",
                "raw": raw_text,
            }
        case _:
            return {
                "kind": "other",
                "is_error": False,
                "ip": "0.0.0.0",
                "user": "unknown",
                "level": "INFO",
                "raw": entry,
            }


def build_transformation_pipeline(
    entries: Iterable[Any],
) -> Iterator[dict[str, Any]]:
    """Chaîne filter() + lambda, map() et route_entry() paresseusement."""
    non_empty = filter(
        lambda item: (
            bool(item.strip()) if isinstance(item, str) else bool(item)
        ),
        entries,
    )
    valid_entries = filter(
        lambda item: not (
            isinstance(item, str) and "CORRUPTED" in item.upper()
        ),
        non_empty,
    )
    normalized_stream = map(normalize_entry, valid_entries)
    return map(route_entry, normalized_stream)

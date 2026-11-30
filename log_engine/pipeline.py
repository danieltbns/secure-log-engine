"""Module 2 : filtrage, normalisation et routage des logs."""

import ipaddress
from collections.abc import Iterable, Iterator
from typing import Any

from log_engine.ingestion import ParsedLine

LEVELS = {"INFO", "WARNING", "ERROR", "CRITICAL"}


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_valid_entry(entry: ParsedLine) -> bool:
    """Vérifie qu'un log a une IP correcte, un niveau connu et un port possible."""
    if isinstance(entry, dict):
        return is_valid_ip(str(entry.get("ip"))) and entry.get("level") in LEVELS
    if isinstance(entry, tuple):
        ip, port, _ = entry
        return is_valid_ip(ip) and 0 <= port <= 65535
    return True


def normalize_entry(entry: ParsedLine) -> ParsedLine:
    """Nettoie un log : espaces en trop, majuscules/minuscules, résumé lisible."""
    if isinstance(entry, str):
        return "[RAW] " + " ".join(entry.split())

    if isinstance(entry, tuple):
        ip, port, protocol = entry
        return (ip.strip(), port, protocol.upper())

    if isinstance(entry, dict):
        clean = dict(entry)
        clean["level"] = str(clean["level"]).strip().upper()
        clean["ip"] = str(clean["ip"]).strip()
        clean["user"] = str(clean["user"]).strip().lower()
        clean["summary"] = f"{clean['level']} | {clean['ip']} | user={clean['user']}"
        return clean

    return entry


def make_event(kind: str, ip: str, user: str, entry: ParsedLine) -> dict[str, Any]:
    """Crée l'événement standard utilisé par la suite de l'analyse."""
    level = "INFO"
    code = 0
    if isinstance(entry, dict):
        level = entry["level"]
        code = entry.get("code", 0)

    return {
        "kind": kind,
        "ip": ip,
        "user": user,
        "level": level,
        "code": code,
        "is_error": kind == "error",
        "raw": entry,
    }


def route_entry(entry: ParsedLine) -> dict[str, Any]:
    """Classe chaque log selon sa forme avec le pattern matching."""
    match entry:
        case {"level": "ERROR" | "CRITICAL", "ip": str(ip), "user": str(user)}:
            return make_event("error", ip, user, entry)
        case {"ip": str(ip), "user": str(user)}:
            return make_event("standard", ip, user, entry)
        case (str(ip), int(), str()):
            return make_event("connection", ip, "unknown", entry)
        case str():
            return make_event("raw", "0.0.0.0", "unknown", entry)
        case _:
            return make_event("other", "0.0.0.0", "unknown", entry)


def build_transformation_pipeline(
    entries: Iterable[ParsedLine],
) -> Iterator[dict[str, Any]]:
    """Enchaîne les filtres et les transformations.

    filter() et map() sont paresseux : rien n'est calculé tant qu'on ne
    parcourt pas le résultat.
    """
    # filter(None, ...) enlève les lignes vides (None)
    not_empty: Iterator[ParsedLine] = filter(None, entries)
    not_corrupted: Iterator[ParsedLine] = filter(
        lambda e: not (isinstance(e, str) and "CORRUPTED" in e), not_empty
    )
    valid: Iterator[ParsedLine] = filter(is_valid_entry, not_corrupted)
    normalized = map(normalize_entry, valid)
    return map(route_entry, normalized)

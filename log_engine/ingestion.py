"""Module 1 : Ingestion mémoire optimisée via générateurs et parsing structuré."""

from __future__ import annotations

import json
from collections.abc import Generator, Iterable
from pathlib import Path
from typing import Any


def read_log_file(file_path: Path) -> Generator[str, None, None]:
    """Lit un fichier de logs ligne par ligne à la demande sans charger la RAM."""
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line.rstrip("\r\n")


def stream_multiple_sources(paths: Iterable[Path]) -> Generator[str, None, None]:
    """Agrège séquentiellement plusieurs sources de logs via `yield from`."""
    for path in paths:
        if path.is_file():
            yield from read_log_file(path)


def parse_log_line(raw_line: str) -> dict[str, Any] | str | None:
    """Parse une ligne brute en dictionnaire structuré avec tuple de connexion.

    Retourne :
    - None si la ligne est vide (sera filtré par filter(None, ...))
    - dict structuré contenant un tuple immutable (IP, Port, Protocole)
    - str brute si la ligne est non structurée (pour routage match-case en Module 2)
    """
    cleaned = raw_line.strip()
    if not cleaned:
        return None

    # Cas 1 : Entrée au format JSON
    if cleaned.startswith("{") and cleaned.endswith("}"):
        try:
            data = json.loads(cleaned)
            conn_tuple: tuple[str, int, str] = (
                str(data.get("ip", "0.0.0.0")),
                int(data.get("port", 0)),
                str(data.get("protocol", "UNKNOWN")).upper(),
            )
            return {
                "format": "json",
                "timestamp": str(data.get("timestamp", "")),
                "level": str(data.get("level", "INFO")).upper(),
                "connection": conn_tuple,
                "ip": conn_tuple[0],
                "user": str(data.get("user", "anonymous")),
                "code": int(data.get("code", 0)),
                "payload": data,
            }
        except (json.JSONDecodeError, ValueError, TypeError):
            return cleaned

    # Cas 2 : Entrée texte délimitée par ' | '
    parts = [part.strip() for part in cleaned.split("|")]
    if len(parts) == 5:
        timestamp, level, endpoint, user_field, message = parts
        try:
            ip_port, proto = endpoint.split("/")
            ip, port_str = ip_port.split(":")
            conn_tuple = (ip.strip(), int(port_str), proto.strip().upper())
            user = user_field.removeprefix("user=").strip()
            return {
                "format": "structured",
                "timestamp": timestamp,
                "level": level.upper(),
                "connection": conn_tuple,
                "ip": conn_tuple[0],
                "user": user,
                "code": 401 if "AUTH_FAILED" in message else 200,
                "payload": message,
            }
        except ValueError:
            return cleaned

    # Cas 3 : Chaîne brute non reconnue (conservée pour traitement dans match-case)
    return cleaned
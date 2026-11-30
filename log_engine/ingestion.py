"""Module 1 : lecture des fichiers de logs et parsing des lignes."""

import json
import logging
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Une ligne parsée peut être un dict, un tuple (ip, port, protocole),
# une chaîne brute, ou None si la ligne était vide.
ParsedLine = dict[str, Any] | tuple[str, int, str] | str | None

# Ligne de flux réseau seule, par exemple "45.33.32.156:22/SSH"
FLOW_REGEX = re.compile(r"^([\d.]+):(\d+)/([A-Za-z]+)$")


def read_log_file(path: Path) -> Iterator[str]:
    """Renvoie les lignes d'un fichier une par une, sans charger tout le fichier."""
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            yield line.rstrip("\n")


def stream_multiple_sources(paths: Iterable[Path]) -> Iterator[str]:
    """Lit plusieurs fichiers à la suite grâce à yield from."""
    for path in paths:
        if not path.is_file():
            logger.warning("Fichier introuvable, ignoré : %s", path)
            continue
        try:
            yield from read_log_file(path)
        except OSError as error:
            logger.error("Erreur de lecture sur %s : %s", path, error)


def parse_json_line(line: str) -> dict[str, Any] | str:
    """Parse une ligne au format JSON. Si elle est invalide, on garde le texte."""
    try:
        data = json.loads(line)
        connection = (str(data["ip"]), int(data["port"]), str(data["protocol"]).upper())
        code = int(data.get("code", 0))
    except (json.JSONDecodeError, KeyError, ValueError, TypeError):
        return line

    return {
        "timestamp": data.get("timestamp", ""),
        "level": str(data.get("level", "INFO")).upper(),
        "ip": connection[0],
        "user": str(data.get("user", "anonymous")),
        "code": code,
        "connection": connection,
        "payload": data,
    }


def parse_text_line(parts: list[str], line: str) -> dict[str, Any] | str:
    """Parse une ligne "date | niveau | ip:port/proto | user=nom | message"."""
    timestamp, level, address, user, message = parts
    try:
        ip_port, protocol = address.split("/")
        ip, port = ip_port.split(":")
        connection = (ip, int(port), protocol.upper())
    except ValueError:
        return line

    return {
        "timestamp": timestamp,
        "level": level.upper(),
        "ip": ip,
        "user": user.removeprefix("user="),
        "code": 401 if "AUTH_FAILED" in message else 200,
        "connection": connection,
        "payload": message,
    }


def parse_log_line(line: str) -> ParsedLine:
    """Transforme une ligne brute en dict, en tuple ou la laisse telle quelle."""
    line = line.strip()
    if not line:
        return None

    if line.startswith("{"):
        return parse_json_line(line)

    flow = FLOW_REGEX.match(line)
    if flow:
        ip, port, protocol = flow.groups()
        return (ip, int(port), protocol.upper())

    parts = [part.strip() for part in line.split("|")]
    if len(parts) == 5:
        return parse_text_line(parts, line)

    return line

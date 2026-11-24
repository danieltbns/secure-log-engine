"""Générateur de fichiers de logs réalistes pour tester le pipeline en flux."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

LEVELS = ["INFO", "WARNING", "ERROR", "CRITICAL"]
PROTOCOLS = ["TCP", "UDP", "HTTPS", "SSH"]
USERS = ["alice", "bob", "charlie", "admin", "root", "service_api"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.24", "10.0.0.5", "172.16.0.12"]
ATTACKER_IPS = ["45.33.32.156", "185.220.101.4", "203.0.113.99"]


def generate_log_files(
    output_dir: Path, num_lines: int = 20_000
) -> list[Path]:
    """Génère deux fichiers de logs hétérogènes (texte brut et JSONL)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    auth_log = output_dir / "auth_system.log"
    app_log = output_dir / "app_network.jsonl"

    base_time = datetime(2026, 11, 24, 8, 0, 0)

    with auth_log.open("w", encoding="utf-8") as f_auth, app_log.open(
        "w", encoding="utf-8"
    ) as f_app:
        for i in range(num_lines):
            ts = (base_time + timedelta(milliseconds=i * 50)).isoformat()

            # Injection d'une rafale brute-force (6 échecs)
            if i % 2500 == 100:
                attacker = random.choice(ATTACKER_IPS)
                for attempt in range(6):
                    burst_ts = (
                        base_time + timedelta(milliseconds=(i + attempt) * 50)
                    ).isoformat()
                    f_auth.write(
                        f"{burst_ts} | ERROR | "
                        f"{attacker}:22/SSH | user=root | "
                        f"AUTH_FAILED attempt={attempt + 1}\n"
                    )
                continue

            # Injection volontaire de lignes vides ou malformées (~5 % des cas)
            if random.random() < 0.05:
                f_auth.write(
                    "\n" if random.random() < 0.5 else "CORRUPTED_LINE_###\n"
                )
                continue

            ip = random.choice(NORMAL_IPS + ATTACKER_IPS[:1])
            port = random.choice([22, 80, 443, 8080])
            proto = random.choice(PROTOCOLS)
            user = random.choice(USERS)
            level = random.choices(LEVELS, weights=[60, 20, 15, 5])[0]

            if i % 2 == 0:
                msg = (
                    "AUTH_FAILED"
                    if level in {"ERROR", "CRITICAL"}
                    else "REQUEST_OK"
                )
                f_auth.write(
                    f"{ts} | {level} | {ip}:{port}/{proto} | "
                    f"user={user} | {msg}\n"
                )
            else:
                payload = {
                    "timestamp": ts,
                    "level": level,
                    "ip": ip,
                    "port": port,
                    "protocol": proto,
                    "user": user,
                    "code": 401 if level == "ERROR" else 200,
                    "message": (
                        "Unauthorized access" if level == "ERROR" else "OK"
                    ),
                }
                f_app.write(json.dumps(payload) + "\n")

    return [auth_log, app_log]

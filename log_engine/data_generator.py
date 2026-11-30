"""Génère des faux fichiers de logs pour tester le projet."""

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
    output_dir: Path, num_lines: int = 20_000, seed: int | None = 42
) -> list[Path]:
    """Crée trois fichiers de logs de formats différents et renvoie leurs chemins.

    Avec la même seed, on obtient toujours exactement les mêmes fichiers.
    """
    rng = random.Random(seed)
    output_dir.mkdir(parents=True, exist_ok=True)
    auth_path = output_dir / "auth_system.log"
    app_path = output_dir / "app_network.jsonl"
    flow_path = output_dir / "network_flows.txt"
    start = datetime(2026, 11, 24, 8, 0, 0)

    with (
        open(auth_path, "w", encoding="utf-8") as auth_file,
        open(app_path, "w", encoding="utf-8") as app_file,
        open(flow_path, "w", encoding="utf-8") as flow_file,
    ):
        for i in range(num_lines):
            time = (start + timedelta(milliseconds=i * 50)).isoformat()

            # De temps en temps, une attaque : 6 échecs de connexion SSH de suite
            if i % 2500 == 100:
                attacker = rng.choice(ATTACKER_IPS)
                for attempt in range(1, 7):
                    auth_file.write(
                        f"{time} | ERROR | {attacker}:22/SSH | user=root | "
                        f"AUTH_FAILED attempt={attempt}\n"
                    )
                continue

            # Environ 5 % de lignes vides ou abîmées
            if rng.random() < 0.05:
                auth_file.write(rng.choice(["\n", "CORRUPTED_LINE_###\n"]))
                continue

            ip = rng.choice(NORMAL_IPS + ATTACKER_IPS[:1])
            port = rng.choice([22, 80, 443, 8080])
            protocol = rng.choice(PROTOCOLS)
            user = rng.choice(USERS)
            level = rng.choices(LEVELS, weights=[60, 20, 15, 5])[0]
            failed = level in ("ERROR", "CRITICAL")

            if i % 10 == 9:
                flow_file.write(f"{ip}:{port}/{protocol}\n")
            elif i % 2 == 0:
                message = "AUTH_FAILED" if failed else "REQUEST_OK"
                auth_file.write(
                    f"{time} | {level} | {ip}:{port}/{protocol} | "
                    f"user={user} | {message}\n"
                )
            else:
                log = {
                    "timestamp": time,
                    "level": level,
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "user": user,
                    "code": 401 if level == "ERROR" else 200,
                    "message": "Unauthorized access" if level == "ERROR" else "OK",
                }
                app_file.write(json.dumps(log) + "\n")

    return [auth_path, app_path, flow_path]

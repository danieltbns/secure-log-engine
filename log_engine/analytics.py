"""Module 3 : statistiques sur les logs et détection des attaques brute-force."""

from collections import defaultdict
from collections.abc import Iterable
from itertools import chain, islice
from typing import Any


def is_auth_failure(event: dict[str, Any]) -> bool:
    return bool(event["is_error"] and event["code"] == 401)


def compare_with_blacklist(
    active_ips: set[str], blacklist: frozenset[str]
) -> dict[str, set[str]]:
    """Compare les IP vues dans les logs avec la blacklist."""
    return {
        "union": active_ips | blacklist,
        "intersection": active_ips & blacklist,  # IP blacklistées vues dans les logs
        "difference": active_ips - blacklist,  # IP vues mais pas blacklistées
        "symmetric_difference": active_ips ^ blacklist,
    }


def analyze_logs(
    events: Iterable[dict[str, Any]],
    blacklist: frozenset[str],
    threshold: int = 5,
    batch_size: int = 1000,
    max_alerts: int | None = None,
) -> dict[str, Any]:
    """Calcule les statistiques et détecte les attaques brute-force.

    Les logs sont lus par lots de batch_size : on n'a jamais tout le fichier
    en mémoire. Une IP est signalée à chaque fois qu'elle rate threshold
    connexions de suite. Si max_alerts est atteint, on arrête l'analyse.
    """
    if threshold < 1 or batch_size < 1:
        raise ValueError("threshold et batch_size doivent être supérieurs à 0")

    active_ips: set[str] = set()
    error_ips: set[str] = set()
    level_counts: defaultdict[str, int] = defaultdict(int)
    kind_counts: defaultdict[str, int] = defaultdict(int)
    user_counts: defaultdict[str, int] = defaultdict(int)
    failures: defaultdict[str, int] = defaultdict(int)  # échecs de suite par IP
    alerts: list[dict[str, Any]] = []

    total = 0
    batches_done = 0
    stopped = False
    stream = iter(events)

    while (first := next(stream, None)) is not None:
        batch = chain((first,), islice(stream, batch_size - 1))
        for event in batch:
            total += 1
            ip = event["ip"]
            if ip == "0.0.0.0":
                continue  # ligne brute sans IP, rien à compter

            active_ips.add(ip)
            level_counts[event["level"]] += 1
            kind_counts[event["kind"]] += 1
            user_counts[event["user"]] += 1
            if event["is_error"]:
                error_ips.add(ip)

            if not is_auth_failure(event):
                # une requête normale casse la série d'échecs de cette IP
                if event["kind"] != "connection":
                    failures[ip] = 0
                continue

            failures[ip] += 1
            if failures[ip] == threshold:
                failures[ip] = 0  # on repart de zéro pour la prochaine attaque
                alerts.append(
                    {
                        "ip": ip,
                        "user": event["user"],
                        "failures": threshold,
                        "blacklisted": ip in blacklist,
                    }
                )
                if max_alerts is not None and len(alerts) >= max_alerts:
                    stopped = True
                    break
        else:
            # pas de break : le lot a été analysé en entier
            batches_done += 1
            continue
        break  # le for a fait un break, on sort aussi du while

    return {
        "total_events": total,
        "active_ips": active_ips,
        "error_ips": error_ips,
        "blacklist_comparison": compare_with_blacklist(active_ips, blacklist),
        "level_counts": dict(level_counts),
        "kind_counts": dict(kind_counts),
        "user_counts": dict(user_counts),
        "alerts": alerts,
        "batches_done": batches_done,
        "completed": not stopped,
    }

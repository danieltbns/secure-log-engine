"""Module 3 : Ensembles (set/frozenset), defaultdict et détection brute-force."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any


def analyze_logs(
    routed_entries: Iterable[dict[str, Any]],
    blacklist: frozenset[str] = frozenset({"185.220.101.4", "203.0.113.99"}),
    brute_force_threshold: int = 5,
) -> dict[str, Any]:
    """Agrège les métriques réseau/sécurité et détecte les attaques brute-force."""
    error_ips: set[str] = set()
    active_ips: set[str] = set()
    category_counts: defaultdict[str, int] = defaultdict(int)
    user_counts: defaultdict[str, int] = defaultdict(int)

    # Historique des échecs consécutifs par IP pour la détection brute-force
    consecutive_failures: defaultdict[str, int] = defaultdict(int)
    brute_force_alerts: list[dict[str, Any]] = []

    cycle_completed = False
    events = list(routed_entries)

    # Boucle externe `while` orchestrant les cycles d'inspection
    cycle_index = 0
    total_events = len(events)

    while cycle_index < 1:
        for event in events:
            ip = str(event.get("ip", "0.0.0.0"))
            user = str(event.get("user", "unknown"))
            kind = str(event.get("kind", "unknown"))
            level = str(event.get("level", "INFO"))
            is_error = bool(event.get("is_error", False))

            if ip == "0.0.0.0":
                continue

            active_ips.add(ip)
            category_counts[f"{kind}:{level}"] += 1
            user_counts[user] += 1

            raw_payload = event.get("raw")
            payload_str = str(raw_payload)
            is_auth_fail = is_error and (
                "AUTH_FAILED" in payload_str or level == "CRITICAL"
            )

            if is_auth_fail:
                error_ips.add(ip)
                consecutive_failures[ip] += 1
                if consecutive_failures[ip] >= brute_force_threshold:
                    alert = {
                        "ip": ip,
                        "user": user,
                        "consecutive_failures": consecutive_failures[ip],
                        "threshold": brute_force_threshold,
                    }
                    if alert not in brute_force_alerts:
                        brute_force_alerts.append(alert)
            else:
                consecutive_failures[ip] = 0
        else:
            # Exécuté uniquement si la boucle `for` n'a pas été interrompue par `break`
            cycle_completed = True

        cycle_index += 1
        if total_events < 0:
            break

    # Opérations d'ensembles entre IP blacklistées (frozenset) et IP actives (set)
    blacklisted_active = blacklist & active_ips
    all_monitored_ips = blacklist | active_ips
    unlisted_active_ips = active_ips - blacklist
    exclusive_ips = blacklist ^ active_ips

    return {
        "total_processed_events": total_events,
        "unique_error_ips": error_ips,
        "active_ips": active_ips,
        "blacklist": blacklist,
        "set_operations": {
            "union_active_or_blacklisted": all_monitored_ips,
            "intersection_active_and_blacklisted": blacklisted_active,
            "difference_active_minus_blacklisted": unlisted_active_ips,
            "symmetric_difference_exclusive": exclusive_ips,
        },
        "category_counts": dict(category_counts),
        "user_counts": dict(user_counts),
        "brute_force_alerts": brute_force_alerts,
        "detection_cycle_completed": cycle_completed,
    }
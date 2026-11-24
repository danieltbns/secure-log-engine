"""Module 4 : Moteur de règles (*args, **kwargs) et audit globals/locals."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SecurityRule = Callable[
    [dict[str, Any], dict[str, Any]],
    list[dict[str, Any]],
]


def rule_blacklisted_ip(
    analytics_report: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Signale toute IP active présente dans la blacklist."""
    blacklist: frozenset[str] = config.get("blacklist", frozenset())
    active_ips: set[str] = analytics_report.get("active_ips", set())
    matched = sorted(active_ips & blacklist)
    if not matched:
        return []
    return [
        {
            "rule": "rule_blacklisted_ip",
            "severity": "HIGH",
            "ips": matched,
            "message": (
                f"IP(s) blacklistée(s) détectée(s) : {', '.join(matched)}"
            ),
        }
    ]


def rule_brute_force_threshold(
    analytics_report: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Filtre les alertes brute-force dépassant un seuil."""
    min_failures: int = int(config.get("min_consecutive_failures", 5))
    alerts: list[dict[str, Any]] = analytics_report.get(
        "brute_force_alerts", []
    )
    triggered = [
        alert
        for alert in alerts
        if int(alert.get("consecutive_failures", 0)) >= min_failures
    ]
    if not triggered:
        return []
    return [
        {
            "rule": "rule_brute_force_threshold",
            "severity": "CRITICAL",
            "count": len(triggered),
            "alerts": triggered,
            "message": (
                f"{len(triggered)} alerte(s) brute-force >= "
                f"{min_failures} échecs consécutifs"
            ),
        }
    ]


def rule_high_error_volume(
    analytics_report: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Alerte si le nombre d'IP en erreur dépasse le seuil."""
    max_error_ips: int = int(config.get("max_error_ips", 3))
    error_ips: set[str] = analytics_report.get("unique_error_ips", set())
    if len(error_ips) <= max_error_ips:
        return []
    return [
        {
            "rule": "rule_high_error_volume",
            "severity": "MEDIUM",
            "error_ip_count": len(error_ips),
            "threshold": max_error_ips,
            "message": (
                f"Volume d'IP en erreur élevé "
                f"({len(error_ips)} > {max_error_ips})"
            ),
        }
    ]


def apply_security_rules(
    analytics_report: dict[str, Any],
    *rules: SecurityRule,
    **kwargs: Any,
) -> list[dict[str, Any]]:
    """Exécute dynamiquement les règles (*args) avec options (**kwargs)."""
    findings: list[dict[str, Any]] = []
    for rule_fn in rules:
        if not callable(rule_fn):
            continue
        try:
            findings.extend(rule_fn(analytics_report, kwargs))
        except Exception as exc:
            rule_name = getattr(rule_fn, "__name__", "unknown_rule")
            findings.append(
                {
                    "rule": rule_name,
                    "severity": "ERROR",
                    "message": f"Erreur d'exécution de la règle : {exc}",
                }
            )
    return findings


def _summarize_scope(mapping: dict[str, Any]) -> dict[str, str]:
    """Formate les variables d'une portée (globals/locals) pour l'audit."""
    summary: dict[str, str] = {}
    for key, value in mapping.items():
        if key.startswith("__"):
            continue
        type_name = type(value).__name__
        if isinstance(value, (int, float, bool, str)):
            repr_val = repr(value)
            if len(repr_val) > 80:
                repr_val = repr_val[:77] + "..."
            summary[key] = f"({type_name}) {repr_val}"
        elif isinstance(value, (set, frozenset, list, tuple, dict)):
            summary[key] = f"({type_name}) len={len(value)}"
        else:
            summary[key] = f"({type_name})"
    return summary


def audit_runtime_context(
    output_path: Path | None = None,
    extra_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Inspecte globals() et locals() et exporte un rapport d'audit."""
    local_snapshot = dict(locals())
    global_snapshot = dict(globals())

    locals_count = len(
        [k for k in local_snapshot if not k.startswith("__")]
    )
    globals_count = len(
        [k for k in global_snapshot if not k.startswith("__")]
    )

    report: dict[str, Any] = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "locals_count": locals_count,
        "globals_count": globals_count,
        "locals_variables": _summarize_scope(local_snapshot),
        "globals_variables": _summarize_scope(global_snapshot),
    }
    if extra_context is not None:
        report["caller_locals_variables"] = _summarize_scope(extra_context)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)

    return report

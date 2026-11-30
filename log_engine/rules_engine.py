"""Module 4 : moteur de règles de sécurité et audit des variables en mémoire."""

import json
import logging
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Une règle reçoit le rapport d'analyse et la configuration,
# et renvoie une liste d'alertes (vide si rien à signaler).
Rule = Callable[[dict[str, Any], dict[str, Any]], list[dict[str, str]]]


def rule_blacklisted_ip(
    report: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, str]]:
    """Alerte si une IP de la blacklist apparaît dans les logs."""
    blacklist = config.get("blacklist", frozenset())
    found = sorted(report["active_ips"] & blacklist)
    if not found:
        return []
    return [
        {
            "rule": "blacklisted_ip",
            "severity": "HIGH",
            "message": f"IP blacklistée active : {', '.join(found)}",
        }
    ]


def rule_brute_force(
    report: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, str]]:
    """Alerte s'il y a eu au moins une attaque brute-force."""
    alerts = report["alerts"]
    if not alerts:
        return []
    ips = sorted({alert["ip"] for alert in alerts})
    return [
        {
            "rule": "brute_force",
            "severity": "CRITICAL",
            "message": f"{len(alerts)} attaque(s) brute-force depuis {', '.join(ips)}",
        }
    ]


def rule_too_many_error_ips(
    report: dict[str, Any], config: dict[str, Any]
) -> list[dict[str, str]]:
    """Alerte si trop d'IP différentes génèrent des erreurs."""
    limit = config.get("max_error_ips", 3)
    count = len(report["error_ips"])
    if count <= limit:
        return []
    return [
        {
            "rule": "too_many_error_ips",
            "severity": "MEDIUM",
            "message": f"{count} IP en erreur (limite : {limit})",
        }
    ]


def apply_security_rules(*args: Rule, **kwargs: Any) -> list[dict[str, str]]:
    """Applique toutes les règles reçues au rapport d'analyse.

    args contient les fonctions de règles. kwargs contient le rapport
    (report=...) et les paramètres de configuration des règles.
    """
    report = kwargs.pop("report", None)
    if report is None:
        raise ValueError("Il faut passer le rapport avec report=...")

    findings: list[dict[str, str]] = []
    for rule in args:
        if not callable(rule):
            raise TypeError(f"{rule!r} n'est pas une fonction")
        try:
            findings.extend(rule(report, kwargs))
        except Exception as error:
            # une règle qui plante ne doit pas empêcher les autres de tourner
            logger.error("La règle %s a échoué : %s", rule.__name__, error)
    return findings


def describe_variables(variables: dict[str, Any]) -> dict[str, str]:
    """Donne le type de chaque variable, avec sa valeur ou sa taille."""
    description = {}
    for name, value in variables.items():
        if name.startswith("__"):
            continue
        text = type(value).__name__
        if isinstance(value, (list, tuple, set, frozenset, dict)):
            text += f" (taille {len(value)})"
        elif isinstance(value, (bool, int, float, str, Path)):
            text += f" = {str(value)[:60]}"
        description[name] = text
    return description


def audit_runtime_context(
    caller_locals: dict[str, Any],
    caller_globals: dict[str, Any],
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Fait un rapport des variables chargées en mémoire avec globals() et locals().

    L'appelant transmet ses propres locals() et globals(). On ajoute ceux
    de cette fonction et du module, puis on exporte le tout en JSON.
    """
    audit = {
        "date": datetime.now().isoformat(timespec="seconds"),
        "audit_locals": describe_variables(locals()),
        "rules_engine_globals": describe_variables(globals()),
        "caller_locals": describe_variables(caller_locals),
        "caller_globals": describe_variables(caller_globals),
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(audit, file, indent=2, ensure_ascii=False)
    return audit

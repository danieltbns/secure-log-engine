"""Point d'entrée principal (CLI) de l'Engine d'analyse de flux de logs."""

from __future__ import annotations

import argparse
import tracemalloc
from pathlib import Path

from log_engine.analytics import analyze_logs
from log_engine.data_generator import generate_log_files
from log_engine.ingestion import parse_log_line, stream_multiple_sources
from log_engine.pipeline import build_transformation_pipeline
from log_engine.rules_engine import (
    apply_security_rules,
    audit_runtime_context,
    rule_blacklisted_ip,
    rule_brute_force_threshold,
    rule_high_error_volume,
)


def parse_args() -> argparse.Namespace:
    """Parse les arguments de la ligne de commande."""
    parser = argparse.ArgumentParser(
        description=(
            "Engine CLI d'analyse de flux de logs sécurisé "
            "en temps réel."
        )
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("data"),
        help="Répertoire contenant ou recevant les fichiers de logs.",
    )
    parser.add_argument(
        "--generate",
        type=int,
        default=0,
        metavar="N",
        help=(
            "Génère N lignes de logs de test avant l'analyse "
            "(ex. --generate 20000)."
        ),
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Seuil d'échecs consécutifs pour la détection brute-force.",
    )
    parser.add_argument(
        "--audit-out",
        type=Path,
        default=Path("data/runtime_audit.json"),
        help="Chemin du rapport d'introspection globals()/locals().",
    )
    return parser.parse_args()


def main() -> None:
    """Exécute le pipeline complet de bout en bout."""
    args = parse_args()

    blacklist = frozenset({"185.220.101.4", "203.0.113.99"})

    if args.generate > 0:
        log_files = generate_log_files(args.data_dir, num_lines=args.generate)
    else:
        log_files = sorted(args.data_dir.glob("*.*"))
        log_files = [
            p for p in log_files if p.suffix in {".log", ".jsonl", ".txt"}
        ]

    if not log_files:
        log_files = generate_log_files(args.data_dir, num_lines=10_000)
  
    tracemalloc.start()    
    
    # Module 1 : Flux paresseux multi-sources + parsing
    raw_stream = stream_multiple_sources(log_files)
    parsed_stream = (parse_log_line(line) for line in raw_stream)

    # Module 2 : Filtrage, normalisation et routage match-case
    routed_stream = build_transformation_pipeline(parsed_stream)

    # Module 3 : Agrégations d'ensembles, compteurs et détection brute-force
    analytics = analyze_logs(
        routed_stream,
        blacklist=blacklist,
        brute_force_threshold=args.threshold,
    )

    # Module 4 : Moteur de règles modulaire (*args, **kwargs)
    findings = apply_security_rules(
        analytics,
        rule_blacklisted_ip,
        rule_brute_force_threshold,
        rule_high_error_volume,
        blacklist=blacklist,
        min_consecutive_failures=args.threshold,
        max_error_ips=3,
    )

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Audit mémoire / contexte via globals() et locals()
    audit_runtime_context(
        output_path=args.audit_out,
        extra_context={
            "total_events": analytics["total_processed_events"],
            "findings_count": len(findings),
            "peak_memory_kb": round(peak_bytes / 1024, 1),
        },
    )

    print("=== RÉSUMÉ DE L'ANALYSE ===")
    print(f"Fichiers traités      : {[p.name for p in log_files]}")
    print(f"Événements analysés    : {analytics['total_processed_events']}")
    print(f"IP uniques en erreur  : {sorted(analytics['unique_error_ips'])}")
    blacklisted_active = sorted(
        analytics["set_operations"]["intersection_active_and_blacklisted"]
    )
    print(f"IP actives & blacklist : {blacklisted_active}")
    print(f"Alertes brute-force   : {len(analytics['brute_force_alerts'])}")
    print(f"Cycle complet validé  : {analytics['detection_cycle_completed']}")
    print(f"Règles déclenchées    : {len(findings)}")
    for item in findings:
        print(f"  - [{item['severity']}] {item['rule']} : {item['message']}")
    print(f"Pic mémoire tracé     : {round(peak_bytes / 1024, 1)} KB")
    print(f"Rapport d'audit       : {args.audit_out}")


if __name__ == "__main__":
    main()

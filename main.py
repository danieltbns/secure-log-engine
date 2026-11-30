"""Lance toute l'analyse de logs depuis la ligne de commande.

Exemples :
    python main.py
    python main.py --generate 100000
    python main.py --threshold 3 --max-alerts 2
"""

import argparse
import json
import logging
import sys
import tracemalloc
from pathlib import Path
from typing import Any

from log_engine.analytics import analyze_logs
from log_engine.data_generator import generate_log_files
from log_engine.ingestion import parse_log_line, stream_multiple_sources
from log_engine.pipeline import build_transformation_pipeline
from log_engine.rules_engine import (
    apply_security_rules,
    audit_runtime_context,
    rule_blacklisted_ip,
    rule_brute_force,
    rule_too_many_error_ips,
)

BLACKLIST = frozenset({"185.220.101.4", "203.0.113.99"})
EXTENSIONS = (".log", ".jsonl", ".txt")

logger = logging.getLogger("main")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyse de logs de sécurité")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("data/sample"),
        help="dossier des logs à analyser (par défaut le jeu de test fourni)",
    )
    parser.add_argument(
        "--generate",
        type=int,
        default=0,
        metavar="N",
        help="génère N lignes de logs dans data/generated puis les analyse",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="nombre d'échecs de suite pour détecter une attaque (défaut : 5)",
    )
    parser.add_argument(
        "--max-alerts",
        type=int,
        default=None,
        help="arrête l'analyse après ce nombre d'attaques détectées",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output"),
        help="dossier où sont écrits les rapports JSON",
    )
    return parser.parse_args(argv)


def find_log_files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        raise FileNotFoundError(f"Dossier introuvable : {folder}")
    files = sorted(path for path in folder.iterdir() if path.suffix in EXTENSIONS)
    if not files:
        raise FileNotFoundError(f"Aucun fichier de logs dans {folder}")
    return files


def run(args: argparse.Namespace) -> None:
    if args.generate > 0:
        files = generate_log_files(Path("data/generated"), args.generate)
    else:
        files = find_log_files(args.data_dir)

    tracemalloc.start()

    # Modules 1 et 2 : ces lignes ne lisent rien encore, elles préparent le flux
    lines = stream_multiple_sources(files)
    parsed = map(parse_log_line, lines)
    events = build_transformation_pipeline(parsed)

    # Module 3 : c'est ici que les fichiers sont réellement parcourus
    report = analyze_logs(
        events, BLACKLIST, threshold=args.threshold, max_alerts=args.max_alerts
    )
    peak_memory = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    # Module 4 : les règles sont passées comme arguments, la config en kwargs
    findings = apply_security_rules(
        rule_blacklisted_ip,
        rule_brute_force,
        rule_too_many_error_ips,
        report=report,
        blacklist=BLACKLIST,
        max_error_ips=3,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    with open(args.output_dir / "findings.json", "w", encoding="utf-8") as file:
        json.dump(findings, file, indent=2, ensure_ascii=False)
    audit_runtime_context(locals(), globals(), args.output_dir / "audit.json")

    print_summary(files, report, findings, peak_memory, args.output_dir)


def print_summary(
    files: list[Path],
    report: dict[str, Any],
    findings: list[dict[str, str]],
    peak_memory: int,
    output_dir: Path,
) -> None:
    blacklisted = sorted(report["blacklist_comparison"]["intersection"])
    print("=== Résultat de l'analyse ===")
    print(f"Fichiers analysés      : {', '.join(f.name for f in files)}")
    print(f"Événements             : {report['total_events']}")
    print(f"Par niveau             : {report['level_counts']}")
    print(f"IP en erreur           : {', '.join(sorted(report['error_ips']))}")
    print(f"IP blacklistées vues   : {', '.join(blacklisted) or 'aucune'}")
    print(f"Attaques brute-force   : {len(report['alerts'])}")
    print(f"Lots analysés          : {report['batches_done']}")
    print(f"Analyse complète       : {'oui' if report['completed'] else 'non'}")
    print(f"Pic mémoire            : {peak_memory / 1024:.0f} Ko")
    print(f"\nAlertes ({len(findings)}) :")
    for finding in findings:
        print(f"  [{finding['severity']}] {finding['message']}")
    print(f"\nRapports enregistrés dans {output_dir}/")


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s : %(message)s")
    args = parse_args(argv)
    try:
        run(args)
    except (FileNotFoundError, ValueError) as error:
        logger.error("%s", error)
        return 1
    except OSError as error:
        logger.error("Problème de lecture ou d'écriture : %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

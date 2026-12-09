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
    parser.add_argument(
        "--menu",
        action="store_true",
        help="Lance le menu interactif dans le terminal",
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


def run_interactive_menu(base_args: argparse.Namespace) -> int:
    """Affiche un menu interactif pour piloter le moteur depuis le terminal."""
    data_dir = Path(base_args.data_dir)
    threshold: int = base_args.threshold
    max_alerts: int | None = getattr(base_args, "max_alerts", None)
    output_dir = Path(getattr(base_args, "output_dir", "output"))

    while True:
        print("\n" + "=" * 47)
        print("   SECURE LOG ENGINE - MENU INTERACTIF")
        print("=" * 47)
        print(f"  Dossier actif : {data_dir}")
        print(f"  Seuil brute-force : {threshold} | Max alertes : {max_alerts}")
        print("-" * 47)
        print("  [1] Analyser le jeu de test par défaut (data/sample/)")
        print("  [2] Analyser un dossier personnalisé")
        print("  [3] Générer des logs synthétiques et les analyser")
        print("  [4] Configurer les seuils (brute-force / max alertes)")
        print("  [5] Afficher le dernier rapport d'audit (audit.json)")
        print("  [0] Quitter")
        print("=" * 47)

        choice = input("Votre choix : ").strip()

        if choice == "1":
            args = argparse.Namespace(**vars(base_args))
            args.data_dir = Path("data/sample")
            args.generate = 0
            args.threshold = threshold
            args.max_alerts = max_alerts
            run(args)

        elif choice == "2":
            custom = input("Chemin du dossier de logs : ").strip().strip('"')
            if not custom:
                print("Chemin vide, retour au menu.")
                continue
            candidate = Path(custom)
            if not candidate.is_dir():
                print(f"Erreur : '{candidate}' n'est pas un dossier valide.")
                continue
            data_dir = candidate
            args = argparse.Namespace(**vars(base_args))
            args.data_dir = data_dir
            args.generate = 0
            args.threshold = threshold
            args.max_alerts = max_alerts
            try:
                run(args)
            except (FileNotFoundError, OSError) as exc:
                print(f"Erreur lors de l'analyse : {exc}")

        elif choice == "3":
            raw_n = input("Nombre de lignes à générer (ex: 10000) : ").strip()
            if not raw_n.isdigit() or int(raw_n) <= 0:
                print("Veuillez saisir un entier positif.")
                continue
            args = argparse.Namespace(**vars(base_args))
            args.generate = int(raw_n)
            args.threshold = threshold
            args.max_alerts = max_alerts
            run(args)

        elif choice == "4":
            raw_t = input(f"Nouveau seuil brute-force [{threshold}] : ").strip()
            if raw_t.isdigit() and int(raw_t) > 0:
                threshold = int(raw_t)
            raw_m = input(
                f"Max alertes avant arrêt (0 = illimité) [{max_alerts or 0}] : "
            ).strip()
            if raw_m.isdigit():
                val = int(raw_m)
                max_alerts = val if val > 0 else None
            print("Configuration mise à jour.")

        elif choice == "5":
            audit_file = output_dir / "audit.json"
            if not audit_file.is_file():
                print("Aucun audit trouvé. Lancez d'abord une analyse.")
                continue
            data = json.loads(audit_file.read_text(encoding="utf-8"))
            print(json.dumps(data, indent=2, ensure_ascii=False)[:1500])
            print("... (voir output/audit.json pour le rapport complet)")

        elif choice == "0":
            print("Fermeture de Secure Log Engine.")
            return 0

        else:
            print("Choix invalide, veuillez entrer un chiffre entre 0 et 5.")


def main(argv: list[str] | None = None) -> int:
    """Point d'entrée CLI."""
    args = parse_args(argv)
    if args.menu:
        return run_interactive_menu(args)
    try:
        run(args)
    except FileNotFoundError as exc:
        logging.getLogger(__name__).error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

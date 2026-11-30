# Secure Log Engine

Projet final Python ING3 : un programme en ligne de commande qui lit des fichiers de
logs, les nettoie et détecte les comportements suspects (IP sur liste noire, attaques
par force brute, trop d'erreurs).

Les fichiers sont lus ligne par ligne et analysés par lots de 1 000 logs, donc la
mémoire utilisée reste la même quelle que soit la taille des fichiers.

## Installation

Il faut Python 3.12 ou plus récent.

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Mac / Linux
pip install -r requirements.txt
```

## Lancer le programme

```bash
python main.py                            # analyse le jeu de test fourni (data/sample)
python main.py --generate 100000          # crée 100 000 lignes de logs et les analyse
python main.py --threshold 3              # alerte dès 3 échecs de connexion de suite
python main.py --max-alerts 2             # arrête l'analyse après 2 attaques détectées
python main.py --help                     # toutes les options
```

Le résumé s'affiche dans le terminal. Les alertes sont enregistrées dans
`output/findings.json` et l'audit des variables dans `output/audit.json`.

## Organisation du projet

```
main.py                     point d'entrée, enchaîne les 4 modules
log_engine/
    ingestion.py            module 1 : lecture des fichiers et parsing
    pipeline.py             module 2 : filtrage, normalisation, tri des logs
    analytics.py            module 3 : statistiques et détection brute-force
    rules_engine.py         module 4 : règles de sécurité et audit
    data_generator.py       création de faux logs pour les tests
data/sample/                jeu de données de test
tests/                      tests unitaires
rapport.ipynb               rapport qui montre le fonctionnement du projet
requirements.txt            dépendances (généré avec pip freeze)
```

## Où trouver chaque point de l'énoncé

| Demandé dans l'énoncé | Fichier et fonction |
|---|---|
| Générateur avec `yield` | `ingestion.py`, `read_log_file` |
| Plusieurs fichiers avec `yield from` | `ingestion.py`, `stream_multiple_sources` |
| Logs en dictionnaires, tuples `(IP, Port, Protocole)` | `ingestion.py`, `parse_log_line` |
| `filter`, `lambda`, `map` | `pipeline.py`, `build_transformation_pipeline` |
| `match-case` | `pipeline.py`, `route_entry` |
| `set`, `frozenset` et opérations `\|` `&` `-` `^` | `analytics.py`, `compare_with_blacklist` |
| `defaultdict` | `analytics.py`, `analyze_logs` |
| `while`, `for`, `break`, `continue`, `else` | `analytics.py`, `analyze_logs` |
| `apply_security_rules(*args, **kwargs)` | `rules_engine.py` |
| `globals()` et `locals()` | `rules_engine.py`, `audit_runtime_context` |

## Vérifier le code

```bash
python -m unittest      # tests
python -m flake8 .      # respect de la PEP 8
python -m mypy .        # vérification des types
```

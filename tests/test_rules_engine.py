import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

import main
from log_engine.data_generator import generate_log_files
from log_engine.rules_engine import (
    apply_security_rules,
    audit_runtime_context,
    rule_blacklisted_ip,
    rule_brute_force,
    rule_too_many_error_ips,
)

REPORT: dict[str, Any] = {
    "active_ips": {"185.220.101.4", "10.0.0.1"},
    "error_ips": {"185.220.101.4", "10.0.0.1"},
    "alerts": [{"ip": "185.220.101.4"}],
}
BLACKLIST = frozenset({"185.220.101.4"})


def broken_rule(report: dict[str, Any], config: dict[str, Any]) -> list[dict[str, str]]:
    raise RuntimeError("bug")


class TestRules(unittest.TestCase):
    def test_all_rules(self) -> None:
        findings = apply_security_rules(
            rule_blacklisted_ip,
            rule_brute_force,
            rule_too_many_error_ips,
            report=REPORT,
            blacklist=BLACKLIST,
            max_error_ips=1,
        )
        rules = [f["rule"] for f in findings]
        self.assertEqual(rules, ["blacklisted_ip", "brute_force", "too_many_error_ips"])

    def test_config_changes_result(self) -> None:
        findings = apply_security_rules(
            rule_too_many_error_ips, report=REPORT, max_error_ips=5
        )
        self.assertEqual(findings, [])

    def test_broken_rule_does_not_block_others(self) -> None:
        with self.assertLogs("log_engine.rules_engine", level="ERROR"):
            findings = apply_security_rules(
                broken_rule, rule_brute_force, report=REPORT
            )
        self.assertEqual(len(findings), 1)

    def test_errors(self) -> None:
        with self.assertRaises(TypeError):
            apply_security_rules("texte", report=REPORT)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            apply_security_rules(rule_brute_force)


class TestAudit(unittest.TestCase):
    def test_audit_file(self) -> None:
        counter = 42
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            audit = audit_runtime_context(locals(), globals(), path)
            saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(audit["caller_locals"]["counter"], f"int = {counter}")
        self.assertIn("REPORT", audit["caller_globals"])
        self.assertIn("apply_security_rules", audit["rules_engine_globals"])
        self.assertEqual(saved, audit)


class TestMain(unittest.TestCase):
    def test_full_run(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            data = Path(folder) / "data"
            output = Path(folder) / "output"
            generate_log_files(data, num_lines=5000, seed=1)
            with redirect_stdout(io.StringIO()) as printed:
                code = main.main(["--data-dir", str(data), "--output-dir", str(output)])
            self.assertEqual(code, 0)
            self.assertIn("Résultat de l'analyse", printed.getvalue())
            findings = json.loads(
                (output / "findings.json").read_text(encoding="utf-8")
            )
            self.assertIn("brute_force", [f["rule"] for f in findings])
            self.assertTrue((output / "audit.json").is_file())

    def test_missing_folder(self) -> None:
        with self.assertLogs("main", level="ERROR"):
            self.assertEqual(main.main(["--data-dir", "/dossier/inexistant"]), 1)


if __name__ == "__main__":
    unittest.main()

"""Tests unitaires et d'intégration pour le pipeline d'analyse de logs."""

from __future__ import annotations

import json
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from log_engine.analytics import analyze_logs
from log_engine.data_generator import generate_log_files
from log_engine.ingestion import (
    parse_log_line,
    read_log_file,
    stream_multiple_sources,
)
from log_engine.pipeline import (
    build_transformation_pipeline,
    normalize_entry,
    route_entry,
)
from log_engine.rules_engine import (
    apply_security_rules,
    audit_runtime_context,
    rule_blacklisted_ip,
    rule_brute_force_threshold,
    rule_high_error_volume,
)


class TestIngestionModule1(unittest.TestCase):
    """Tests Module 1 : générateurs yield/yield from et parsing."""

    def test_read_and_stream_multiple_sources_lazy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            file_a = tmp_path / "a.log"
            file_b = tmp_path / "b.log"
            file_a.write_text("line1\nline2\n", encoding="utf-8")
            file_b.write_text("line3\n", encoding="utf-8")

            gen_a = read_log_file(file_a)
            self.assertEqual(next(gen_a), "line1")
            self.assertEqual(list(gen_a), ["line2"])

            streamed = list(stream_multiple_sources([file_a, file_b]))
            self.assertEqual(streamed, ["line1", "line2", "line3"])

    def test_parse_log_line_formats_and_empty(self) -> None:
        self.assertIsNone(parse_log_line("   \n  "))

        structured = parse_log_line(
            "2026-11-24T08:00:00 | ERROR | 192.168.1.10:22/SSH | "
            "user=Alice | AUTH_FAILED"
        )
        self.assertIsInstance(structured, dict)
        assert isinstance(structured, dict)
        self.assertEqual(structured["connection"], ("192.168.1.10", 22, "SSH"))
        self.assertEqual(structured["level"], "ERROR")
        self.assertEqual(structured["code"], 401)

        json_line = json.dumps(
            {
                "timestamp": "2026-11-24T08:00:01",
                "level": "info",
                "ip": "10.0.0.5",
                "port": 443,
                "protocol": "https",
                "user": "Bob",
                "code": 200,
            }
        )
        parsed_json = parse_log_line(json_line)
        self.assertIsInstance(parsed_json, dict)
        assert isinstance(parsed_json, dict)
        self.assertEqual(parsed_json["connection"], ("10.0.0.5", 443, "HTTPS"))

        raw = parse_log_line("UNSTRUCTURED_ALERT_MSG")
        self.assertEqual(raw, "UNSTRUCTURED_ALERT_MSG")


class TestPipelineModule2(unittest.TestCase):
    """Tests du Module 2 : filter/lambda, map/normalisation et match-case."""

    def test_normalize_and_route_match_case(self) -> None:
        norm_dict = normalize_entry(
            {
                "level": "error",
                "ip": " 10.0.0.1 ",
                "user": "ADMIN",
                "connection": ("10.0.0.1", 22, "ssh"),
            }
        )
        self.assertEqual(norm_dict["user"], "admin")
        self.assertEqual(norm_dict["connection"], ("10.0.0.1", 22, "SSH"))

        routed_tuple = route_entry(("10.0.0.8", 22, "SSH"))
        self.assertEqual(routed_tuple["kind"], "connection_tuple")
        self.assertTrue(routed_tuple["is_error"])

        routed_raw = route_entry("[RAW] ALERTE_SYSTEME")
        self.assertEqual(routed_raw["kind"], "raw_text")

    def test_pipeline_filters_empty_and_corrupted(self) -> None:
        inputs = [
            None,
            "   ",
            "CORRUPTED_LINE_###",
            "2026-11-24T08:00:00 | INFO | 192.168.1.10:80/TCP | "
            "user=alice | REQUEST_OK",
            ("172.16.0.12", 443, "HTTPS"),
        ]
        parsed = (
            parse_log_line(item) if isinstance(item, str) else item
            for item in inputs
        )
        results = list(build_transformation_pipeline(parsed))
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["kind"], "standard_log")
        self.assertEqual(results[1]["kind"], "connection_tuple")
    
    def test_normalize_entry_invalid_port_fallback(self) -> None:
        norm = normalize_entry(
            {
                "level": "warning",
                "ip": "10.0.0.2",
                "user": "Bob",
                "connection": ("10.0.0.2", "not_a_port", "tcp"),
            }
        )
        self.assertEqual(norm["connection"], ("10.0.0.2", 0, "TCP"))
        self.assertEqual(norm["level"], "WARNING")
        self.assertEqual(norm["user"], "bob")


class TestAnalyticsModule3(unittest.TestCase):
    """Tests Module 3 : set/frozenset, defaultdict et brute-force."""
    def test_set_operations_and_brute_force_detection(self) -> None:
        events = []
        for i in range(5):
            events.append(
                {
                    "kind": "alert_log",
                    "is_error": True,
                    "ip": "185.220.101.4",
                    "user": "root",
                    "level": "ERROR",
                    "raw": {"message": f"AUTH_FAILED #{i + 1}"},
                }
            )
        events.append(
            {
                "kind": "standard_log",
                "is_error": False,
                "ip": "192.168.1.50",
                "user": "alice",
                "level": "INFO",
                "raw": {"message": "OK"},
            }
        )

        blacklist = frozenset({"185.220.101.4", "203.0.113.99"})
        report = analyze_logs(
            events, blacklist=blacklist, brute_force_threshold=5
        )

        self.assertTrue(report["detection_cycle_completed"])
        self.assertIn("185.220.101.4", report["unique_error_ips"])
        self.assertEqual(
            report["set_operations"]["intersection_active_and_blacklisted"],
            {"185.220.101.4"},
        )
        self.assertEqual(len(report["brute_force_alerts"]), 1)
        self.assertEqual(report["user_counts"]["root"], 5)
        self.assertEqual(report["user_counts"]["alice"], 1)


class TestRulesAndIntegrationModule4(unittest.TestCase):
    """Tests Module 4 (*args, **kwargs, globals/locals) et intégration."""

    def test_rules_engine_and_audit_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            tracemalloc.start()
            files = generate_log_files(tmp_path, num_lines=2000)
            routed = build_transformation_pipeline(
                parse_log_line(line) for line in stream_multiple_sources(files)
            )
            blacklist = frozenset({"185.220.101.4", "203.0.113.99"})
            analytics = analyze_logs(
                routed, blacklist=blacklist, brute_force_threshold=5
            )

            findings = apply_security_rules(
                analytics,
                rule_blacklisted_ip,
                rule_brute_force_threshold,
                rule_high_error_volume,
                blacklist=blacklist,
                min_consecutive_failures=5,
                max_error_ips=1,
            )
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            self.assertGreaterEqual(len(findings), 2)
            self.assertGreater(peak_bytes, 0)

            audit_file = tmp_path / "audit.json"
            audit_data = audit_runtime_context(
                output_path=audit_file,
                extra_context={"peak_kb": round(peak_bytes / 1024, 1)},
            )
            self.assertTrue(audit_file.is_file())
            self.assertIn("globals_variables", audit_data)
            self.assertIn("locals_variables", audit_data)
    
    def test_apply_security_rules_handles_rule_exception(self) -> None:
        def failing_rule(report: dict, config: dict) -> list[dict]:
            raise RuntimeError("panne simulée")

        analytics = {
            "active_ips": {"203.0.113.99"},
            "unique_error_ips": set(),
            "brute_force_alerts": [],
        }
        blacklist = frozenset({"203.0.113.99"})

        findings = apply_security_rules(
            analytics,
            failing_rule,
            rule_blacklisted_ip,
            blacklist=blacklist,
        )

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["rule"], "failing_rule")
        self.assertEqual(findings[0]["severity"], "ERROR")
        self.assertIn("panne simulée", findings[0]["message"])
        self.assertEqual(findings[1]["rule"], "rule_blacklisted_ip")
        self.assertEqual(findings[1]["severity"], "HIGH")        


if __name__ == "__main__":
    unittest.main()

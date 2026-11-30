import unittest
from collections.abc import Iterator

from log_engine.ingestion import parse_log_line
from log_engine.pipeline import (
    build_transformation_pipeline,
    is_valid_entry,
    normalize_entry,
    route_entry,
)


class TestPipeline(unittest.TestCase):
    def test_normalize(self) -> None:
        log = normalize_entry({"level": "error ", "ip": " 10.0.0.1", "user": "ADMIN"})
        assert isinstance(log, dict)
        self.assertEqual(
            (log["level"], log["ip"], log["user"]), ("ERROR", "10.0.0.1", "admin")
        )
        self.assertEqual(
            normalize_entry(("10.0.0.1", 22, "ssh")), ("10.0.0.1", 22, "SSH")
        )
        self.assertEqual(normalize_entry("  a   b "), "[RAW] a b")

    def test_validation(self) -> None:
        self.assertTrue(is_valid_entry({"ip": "10.0.0.1", "level": "INFO"}))
        self.assertFalse(is_valid_entry({"ip": "999.1.1.1", "level": "INFO"}))
        self.assertFalse(is_valid_entry({"ip": "10.0.0.1", "level": "DEBUG"}))
        self.assertFalse(is_valid_entry(("10.0.0.1", 70000, "TCP")))

    def test_routing(self) -> None:
        error = route_entry(
            {"level": "CRITICAL", "ip": "1.2.3.4", "user": "root", "code": 401}
        )
        self.assertEqual(error["kind"], "error")
        self.assertTrue(error["is_error"])
        self.assertEqual(error["code"], 401)
        self.assertEqual(
            route_entry({"level": "INFO", "ip": "1.2.3.4", "user": "bob"})["kind"],
            "standard",
        )
        self.assertEqual(route_entry(("10.0.0.8", 22, "SSH"))["kind"], "connection")
        self.assertEqual(route_entry("[RAW] texte")["kind"], "raw")
        self.assertEqual(route_entry(None)["kind"], "other")

    def test_full_pipeline(self) -> None:
        lines = [
            "",
            "CORRUPTED_LINE_###",
            "2026-11-24 | INFO | 192.168.1.10:80/TCP | user=alice | OK",
            "2026-11-24 | INFO | 999.0.0.1:80/TCP | user=eve | OK",
            "172.16.0.12:443/HTTPS",
            "MESSAGE LIBRE",
        ]
        events = build_transformation_pipeline(map(parse_log_line, lines))
        self.assertIsInstance(events, Iterator)
        self.assertEqual([e["kind"] for e in events], ["standard", "connection", "raw"])


if __name__ == "__main__":
    unittest.main()

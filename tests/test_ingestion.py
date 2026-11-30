import inspect
import json
import tempfile
import unittest
from pathlib import Path

from log_engine.ingestion import parse_log_line, read_log_file, stream_multiple_sources


class TestReading(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        folder = Path(self.tmp.name)
        self.file_a = folder / "a.log"
        self.file_b = folder / "b.log"
        self.missing = folder / "absent.log"
        self.file_a.write_text("ligne1\nligne2\n", encoding="utf-8")
        self.file_b.write_text("ligne3\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_read_one_line_at_a_time(self) -> None:
        lines = read_log_file(self.file_a)
        self.assertTrue(inspect.isgenerator(lines))
        self.assertEqual(next(lines), "ligne1")
        self.assertEqual(list(lines), ["ligne2"])

    def test_several_files(self) -> None:
        lines = stream_multiple_sources([self.file_a, self.file_b])
        self.assertEqual(list(lines), ["ligne1", "ligne2", "ligne3"])

    def test_missing_file_is_skipped(self) -> None:
        with self.assertLogs("log_engine.ingestion", level="WARNING"):
            lines = list(stream_multiple_sources([self.missing, self.file_b]))
        self.assertEqual(lines, ["ligne3"])


class TestParsing(unittest.TestCase):
    def test_empty_line(self) -> None:
        self.assertIsNone(parse_log_line("   "))

    def test_text_line(self) -> None:
        log = parse_log_line(
            "2026-11-24 | error | 192.168.1.10:22/ssh | user=Alice | AUTH_FAILED"
        )
        assert isinstance(log, dict)
        self.assertEqual(log["level"], "ERROR")
        self.assertEqual(log["user"], "Alice")
        self.assertEqual(log["code"], 401)
        self.assertEqual(log["connection"], ("192.168.1.10", 22, "SSH"))

    def test_json_line(self) -> None:
        line = json.dumps(
            {
                "level": "info",
                "ip": "10.0.0.5",
                "port": 443,
                "protocol": "https",
                "user": "Bob",
                "code": 200,
            }
        )
        log = parse_log_line(line)
        assert isinstance(log, dict)
        self.assertEqual(log["level"], "INFO")
        self.assertEqual(log["connection"], ("10.0.0.5", 443, "HTTPS"))

    def test_flow_line_gives_tuple(self) -> None:
        self.assertEqual(
            parse_log_line("45.33.32.156:22/ssh"), ("45.33.32.156", 22, "SSH")
        )

    def test_unknown_lines_stay_text(self) -> None:
        self.assertEqual(parse_log_line("MESSAGE LIBRE"), "MESSAGE LIBRE")
        self.assertEqual(parse_log_line("{pas du json}"), "{pas du json}")
        bad_port = "2026 | INFO | 10.0.0.1:abc/TCP | user=a | OK"
        self.assertEqual(parse_log_line(bad_port), bad_port)


if __name__ == "__main__":
    unittest.main()

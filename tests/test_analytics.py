import itertools
import unittest
from collections.abc import Iterator
from typing import Any

from log_engine.analytics import analyze_logs, compare_with_blacklist

BLACKLIST = frozenset({"185.220.101.4", "203.0.113.99"})


def failure(ip: str) -> dict[str, Any]:
    return {
        "kind": "error",
        "ip": ip,
        "user": "root",
        "level": "ERROR",
        "code": 401,
        "is_error": True,
    }


def success(ip: str) -> dict[str, Any]:
    return {
        "kind": "standard",
        "ip": ip,
        "user": "alice",
        "level": "INFO",
        "code": 200,
        "is_error": False,
    }


class TestStatistics(unittest.TestCase):
    def test_blacklist_comparison(self) -> None:
        result = compare_with_blacklist({"185.220.101.4", "10.0.0.1"}, BLACKLIST)
        self.assertEqual(result["intersection"], {"185.220.101.4"})
        self.assertEqual(result["union"], {"185.220.101.4", "203.0.113.99", "10.0.0.1"})
        self.assertEqual(result["difference"], {"10.0.0.1"})
        self.assertEqual(result["symmetric_difference"], {"203.0.113.99", "10.0.0.1"})

    def test_counters(self) -> None:
        report = analyze_logs(
            [failure("1.1.1.1"), failure("1.1.1.1"), success("2.2.2.2")], BLACKLIST
        )
        self.assertEqual(report["error_ips"], {"1.1.1.1"})
        self.assertEqual(report["user_counts"], {"root": 2, "alice": 1})
        self.assertEqual(report["level_counts"], {"ERROR": 2, "INFO": 1})


class TestBruteForce(unittest.TestCase):
    def test_one_alert_per_attack(self) -> None:
        report = analyze_logs([failure("185.220.101.4")] * 7, BLACKLIST, batch_size=3)
        self.assertEqual(len(report["alerts"]), 1)
        self.assertTrue(report["alerts"][0]["blacklisted"])
        self.assertEqual(report["batches_done"], 3)  # 7 logs en lots de 3
        self.assertTrue(report["completed"])

    def test_long_attack_gives_two_alerts(self) -> None:
        report = analyze_logs([failure("1.1.1.1")] * 10, BLACKLIST)
        self.assertEqual(len(report["alerts"]), 2)

    def test_success_resets_counter(self) -> None:
        logs = (
            [failure("1.1.1.1")] * 4 + [success("1.1.1.1")] + [failure("1.1.1.1")] * 4
        )
        self.assertEqual(analyze_logs(logs, BLACKLIST)["alerts"], [])

    def test_stop_on_max_alerts(self) -> None:
        # flux infini : la fonction ne s'arrête que grâce au break
        def endless() -> Iterator[dict[str, Any]]:
            for i in itertools.count():
                yield from [failure(f"10.0.0.{i % 250}")] * 5

        report = analyze_logs(endless(), BLACKLIST, max_alerts=3)
        self.assertEqual(len(report["alerts"]), 3)
        self.assertFalse(report["completed"])

    def test_bad_parameters(self) -> None:
        with self.assertRaises(ValueError):
            analyze_logs([], BLACKLIST, threshold=0)


if __name__ == "__main__":
    unittest.main()

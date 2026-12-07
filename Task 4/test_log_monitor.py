import unittest
from datetime import datetime, timezone
from log_monitor import parse_line, analyze_events


class LogMonitorTests(unittest.TestCase):
    def test_parse_invalid_user_failure(self):
        line = "Dec 07 02:10:01 demo sshd[1]: Failed password for invalid user admin from 192.0.2.10 port 1 ssh2"
        event = parse_line(line)
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["ip"], "192.0.2.10")
        self.assertEqual(event["timestamp"].hour, 2)

    def test_non_failure_is_ignored(self):
        self.assertIsNone(parse_line("Accepted password for demo from 192.0.2.1"))

    def test_threshold_and_off_hours(self):
        timestamp = datetime(2026, 12, 7, 2, 10, tzinfo=timezone.utc)
        events = [
            {"timestamp": timestamp, "ip": "192.0.2.10", "username": "admin"},
            {"timestamp": timestamp, "ip": "192.0.2.10", "username": "root"},
            {"timestamp": timestamp, "ip": "192.0.2.10", "username": "admin"},
        ]
        result = analyze_events(events, threshold=3)
        self.assertEqual(result["total_failures"], 3)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(len(result["off_hours"]), 3)


if __name__ == "__main__":
    unittest.main()

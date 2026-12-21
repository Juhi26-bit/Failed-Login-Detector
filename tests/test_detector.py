import unittest
from datetime import datetime, timedelta

from detector import detect_suspicious_ips
from detector import detect_distributed_brute_force


# Helper function to create test login events
def make_event(
    source_ip,
    timestamp,
    status="failed",
    username="test_user",
):
    return {
        "source_ip": source_ip,
        "username": username,
        "timestamp": datetime.strptime(
            timestamp, "%Y-%m-%d %H:%M:%S"
        ),
        "status": status,
    }


class DetectionTests(unittest.TestCase):

    # TEST 1: Five failures should generate an alert
    def test_five_failures_trigger_alert(self):
        events = [
            make_event(
                "203.0.113.25",
                f"2026-10-21 09:0{i}:00",
            )
            for i in range(5)
        ]

        alerts = detect_suspicious_ips(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 5)

    # TEST 2: Four failures should NOT generate an alert
    def test_four_failures_do_not_trigger_alert(self):
        events = [
            make_event(
                "198.51.100.17",
                f"2026-10-21 09:0{i}:00",
            )
            for i in range(4)
        ]

        alerts = detect_suspicious_ips(events)

        self.assertEqual(len(alerts), 0)

    # TEST 3: Failures outside the time window should NOT alert
    def test_failures_outside_window_do_not_trigger_alert(self):
        start = datetime(2026, 10, 21, 9, 0, 0)

        events = [
            {
                "source_ip": "192.0.2.10",
                "username": "test_user",
                "timestamp": start + timedelta(minutes=10 * i),
                "status": "failed",
            }
            for i in range(5)
        ]

        alerts = detect_suspicious_ips(events)

        self.assertEqual(len(alerts), 0)

    # TEST 4: successful login after failures should be detected

    def test_success_after_failures_generates_high_alert(self):
        events = [
            make_event(
                "203.0.113.25",
                f"2026-10-21 09:0{i}:00",
            )
            for i in range(5)
        ]

        events.append(
            make_event(
                "203.0.113.25",
                "2026-10-21 09:05:00",
                status="success",
            )
        )

        alerts = detect_suspicious_ips(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertTrue(alerts[0]["success_after_failures"])

    
    # TEST 5: Multiple IPs targeting the same username
    def test_distributed_brute_force_triggers_alert(self):
        events = [
            make_event(
                f"192.0.2.{10 + i}",
                f"2026-10-21 09:0{i}:00",
                username="alice",
            )
            for i in range(5)
        ]

        alerts = detect_distributed_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "alice")
        self.assertEqual(alerts[0]["failed_attempts"], 5)
        self.assertEqual(alerts[0]["unique_source_ips"], 5)
        self.assertEqual(alerts[0]["severity"], "HIGH")


    # TEST 6: Fewer than three unique IPs should not trigger
    def test_distributed_brute_force_two_ips_no_alert(self):
        events = [
            make_event(
                "192.0.2.10",
                f"2026-10-21 09:0{i}:00",
                username="alice",
            )
            for i in range(3)
        ]

        events.extend([
            make_event(
                "192.0.2.11",
                f"2026-10-21 09:0{i}:00",
                username="alice",
            )
            for i in range(3, 5)
        ])

        alerts = detect_distributed_brute_force(events)

        self.assertEqual(len(alerts), 0)


    # TEST 7: Different usernames should not be combined
    def test_different_usernames_no_distributed_alert(self):
        events = [
            make_event(
                f"192.0.2.{10 + i}",
                f"2026-10-21 09:0{i}:00",
                username=f"user_{i}",
            )
            for i in range(5)
        ]

        alerts = detect_distributed_brute_force(events)

        self.assertEqual(len(alerts), 0)


    # TEST 8: Failures outside the time window should not trigger
    def test_distributed_failures_outside_window_no_alert(self):
        events = [
            make_event(
                f"192.0.2.{10 + i}",
                f"2026-10-21 09:{i * 2:02d}:00",
                username="alice",
            )
            for i in range(5)
        ]

        alerts = detect_distributed_brute_force(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()

import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


# Detection settings
THRESHOLD = 5
WINDOW_MINUTES = 5
DISTRIBUTED_MIN_UNIQUE_IPS = 3

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "sample_data" / "auth_logs.csv"
OUTPUT_FILE = BASE_DIR / "reports" / "alerts.csv"

REQUIRED_COLUMNS = {
    "timestamp",
    "username",
    "source_ip",
    "status",
}



def load_authentication_events(file_path):
    """Read the CSV and return all valid authentication events."""

    authentication_events = []
    skipped_rows = 0

    with file_path.open("r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(
            set(reader.fieldnames)
        ):
            raise ValueError(
                "CSV must contain: timestamp, username, "
                "source_ip, status"
            )

        for row in reader:
            try:
                timestamp = datetime.strptime(
                    row["timestamp"].strip(),
                    "%Y-%m-%d %H:%M:%S",
                )

                username = row["username"].strip()
                source_ip = row["source_ip"].strip()
                status = row["status"].strip().lower()

                if not username or not source_ip:
                    raise ValueError("Missing username or source IP")

                if status not in {"success", "failed"}:
                    raise ValueError("Unknown login status")

            except (ValueError, AttributeError, KeyError):
                skipped_rows += 1
                continue

            authentication_events.append({
                "timestamp": timestamp,
                "username": username,
                "source_ip": source_ip,
                "status": status,
            })

    return authentication_events, skipped_rows


def detect_suspicious_ips(events):
    """Detect repeated failures and subsequent successful logins."""

    events_by_account = defaultdict(list)

    # Group events by IP address and username.
    for event in events:
        key = (event["source_ip"], event["username"])
        events_by_account[key].append(event)

    alerts = []
    window = timedelta(minutes=WINDOW_MINUTES)

    for (source_ip, username), account_events in events_by_account.items():

        # Sort all events chronologically.
        account_events.sort(key=lambda event: event["timestamp"])

        # Keep only failed login events for threshold detection.
        failed_events = [
            event for event in account_events
            if event["status"] == "failed"
        ]

        # Check each failed event as a possible window start.
        for start in range(len(failed_events)):

            window_start = failed_events[start]["timestamp"]
            window_end = window_start + window

            matching_events = [
                event
                for event in failed_events[start:]
                if event["timestamp"] <= window_end
            ]

            if len(matching_events) >= THRESHOLD:

                last_failure = matching_events[-1]["timestamp"]

                # Look for a successful login after the failures.
                successful_logins = [
                    event
                    for event in account_events
                    if event["status"] == "success"
                    and event["timestamp"] > last_failure
                    and event["timestamp"] <= last_failure + window
                ]

                success_detected = len(successful_logins) > 0

                alerts.append({
                    "source_ip": source_ip,
                    "username": username,
                    "failed_attempts": len(matching_events),
                    "window_start": window_start.strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "window_end": last_failure.strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "success_after_failures": success_detected,
                    "success_time": (
                        successful_logins[0]["timestamp"].strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                        if success_detected else ""
                    ),
                    "severity": (
                        "HIGH" if success_detected else "MEDIUM"
                    ),
                    "reason": (
                        "Successful login after repeated failures"
                        if success_detected
                        else (
                            f"At least {THRESHOLD} failed logins "
                            f"within {WINDOW_MINUTES} minutes"
                        )
                    ),
                })

                break

    return alerts


def detect_distributed_brute_force(events):
    """Detect failed login attempts against one username from multiple IPs."""

    events_by_username = defaultdict(list)

    # Group failed login events by username.
    for event in events:
        if event["status"] == "failed":
            events_by_username[event["username"]].append(event)

    alerts = []
    window = timedelta(minutes=WINDOW_MINUTES)

    for username, user_events in events_by_username.items():

        # Sort events chronologically.
        user_events.sort(key=lambda event: event["timestamp"])

        # Check each event as a possible start of the time window.
        for start in range(len(user_events)):

            window_start = user_events[start]["timestamp"]
            window_end = window_start + window

            matching_events = [
                event
                for event in user_events[start:]
                if event["timestamp"] <= window_end
            ]

            # Count distinct IP addresses.
            unique_ips = {
                event["source_ip"]
                for event in matching_events
            }

            if (
                len(matching_events) >= THRESHOLD
                and len(unique_ips) >= DISTRIBUTED_MIN_UNIQUE_IPS
            ):

                last_failure = matching_events[-1]["timestamp"]

                alerts.append({
                    "username": username,
                    "failed_attempts": len(matching_events),
                    "unique_source_ips": len(unique_ips),
                    "source_ips": ";".join(sorted(unique_ips)),
                    "window_start": window_start.strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "window_end": last_failure.strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "severity": "HIGH",
                    "reason": (
                        f"{THRESHOLD} or more failed logins from at least "
                        f"{DISTRIBUTED_MIN_UNIQUE_IPS} different IPs "
                        f"within {WINDOW_MINUTES} minutes"
                    ),
                })

                # Generate only one alert per username for now.
                break

    return alerts


def save_alerts(alerts, file_path):
    """Save both types of alerts to a CSV report."""

    fieldnames = [
        "source_ip",
        "username",
        "failed_attempts",
        "window_start",
        "window_end",
        "success_after_failures",
        "success_time",
        "unique_source_ips",
        "source_ips",
        "severity",
        "reason",
    ]

    file_path.parent.mkdir(parents=True, exist_ok=True)

    with file_path.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)


def main():
    if not INPUT_FILE.exists():
        print(f"ERROR: Input file not found: {INPUT_FILE}")
        return

    try:
        events, skipped_rows = load_authentication_events(INPUT_FILE)
    except (OSError, ValueError) as error:
        print(f"ERROR: Could not read the log file: {error}")
        return

    # Run both detection systems.
    single_ip_alerts = detect_suspicious_ips(events)
    distributed_alerts = detect_distributed_brute_force(events)

    # Combine both alert lists.
    alerts = single_ip_alerts + distributed_alerts

    save_alerts(alerts, OUTPUT_FILE)

    print("=== Failed Login Detection System ===")
    print(f"Authentication events analyzed: {len(events)}")
    print(f"Invalid rows skipped: {skipped_rows}")
    print(f"Single-IP alerts: {len(single_ip_alerts)}")
    print(f"Distributed brute-force alerts: {len(distributed_alerts)}")
    print(f"Total alerts generated: {len(alerts)}")

    for alert in alerts:

        if "unique_source_ips" in alert:
            # Display distributed brute-force alert.
            print(
                f"[{alert['severity']}] "
                f"DISTRIBUTED ATTACK | "
                f"User: {alert['username']} | "
                f"{alert['failed_attempts']} failed attempts | "
                f"IPs involved: {alert['unique_source_ips']} | "
                f"IP addresses: {alert['source_ips']}"
            )

        else:
            # Display single-IP brute-force alert.
            print(
                f"[{alert['severity']}] "
                f"IP {alert['source_ip']} | "
                f"User: {alert['username']} | "
                f"{alert['failed_attempts']} failed attempts | "
                f"Success after failures: "
                f"{alert['success_after_failures']}"
            )

    print(f"\nReport saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()

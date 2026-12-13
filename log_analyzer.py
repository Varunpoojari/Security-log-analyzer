import argparse
import json
import sys
from datetime import datetime, timezone

import pandas as pd

REQUIRED_COLUMNS = ("event_type", "status", "source_ip")


class SecurityLogAnalyzer:
    """
    A basic security log analyzer that can detect simple anomalies in log files.
    This class will grow more sophisticated as we add more features.
    """

    def __init__(self, failed_login_threshold=5):
        """
        Initialize the analyzer with basic settings

        Args:
            failed_login_threshold (int): An IP address is flagged when it has
                more than this many failed login attempts.
        """
        self.log_data = None
        self.anomalies = []
        self.failed_login_threshold = failed_login_threshold

    def load_log_file(self, file_path):
        """
        Load a log file for analysis

        The file must be in JSON Lines format (one JSON object per line).
        Blank lines are ignored. Bytes that are not valid UTF-8 are replaced
        rather than rejected: usernames and user agents in auth logs are chosen
        by whoever is connecting, and must not be able to stop the analysis.

        Args:
            file_path (str): Path to the log file

        Returns:
            bool: True if the file was loaded, False otherwise.
        """
        records = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as file:
                for line_number, line in enumerate(file, start=1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError as e:
                        print(
                            f"Error loading log file: invalid JSON on line "
                            f"{line_number}: {e.msg}"
                        )
                        return False
                    if not isinstance(record, dict):
                        print(
                            f"Error loading log file: line {line_number} "
                            f"is not a JSON object"
                        )
                        return False
                    records.append(record)
        except OSError as e:
            print(f"Error loading log file: {e}")
            return False

        self.log_data = pd.DataFrame(records)
        return True

    def detect_basic_anomalies(self):
        """
        Detect basic anomalies in the logs:
        - IP addresses with many failed login attempts
        - successful logins that follow that many failures from the same IP,
          which suggests a password was guessed

        Each call re-analyzes the loaded data and replaces the previous
        findings, so calling it more than once does not duplicate anomalies.

        Returns:
            list[dict]: The detected anomalies, or the string
            "No log data loaded" if no log file has been loaded.

        Raises:
            ValueError: If the log data has entries but is missing a column
                the analysis needs.
        """
        if self.log_data is None:
            return "No log data loaded"

        self.anomalies = []
        if self.log_data.empty:
            return self.anomalies

        missing = [c for c in REQUIRED_COLUMNS if c not in self.log_data.columns]
        if missing:
            raise ValueError(
                f"Log data is missing required column(s): {', '.join(missing)}"
            )

        # Look for failed login attempts
        failed_logins = self.log_data[
            (self.log_data["event_type"] == "login_attempt")
            & (self.log_data["status"] == "failed")
        ]

        # Group by IP address to find suspicious activity
        ip_counts = failed_logins["source_ip"].value_counts()
        suspicious_ips = ip_counts[ip_counts > self.failed_login_threshold].index.tolist()

        # Record findings
        for ip in suspicious_ips:
            self.anomalies.append({
                "type": "suspicious_login_attempts",
                "ip_address": ip,
                "count": int(ip_counts[ip]),
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

        self.anomalies.extend(self._successes_after_failures())
        return self.anomalies

    def _events_in_time_order(self):
        """Login events sorted by timestamp, or in file order if any is unreadable."""
        logins = self.log_data[self.log_data["event_type"] == "login_attempt"]
        if "timestamp" not in logins.columns:
            return logins
        times = pd.to_datetime(
            logins["timestamp"], errors="coerce", utc=True, format="ISO8601"
        )
        if times.isna().any():
            return logins
        return logins.loc[times.sort_values(kind="stable").index]

    def _successes_after_failures(self):
        """Successful logins preceded by more failures than the threshold."""
        failures = {}
        findings = []
        for event in self._events_in_time_order().to_dict("records"):
            ip, status = event["source_ip"], event["status"]
            if status == "failed":
                failures[ip] = failures.get(ip, 0) + 1
            elif status == "success":
                # A success ends the run, so each one is judged on its own
                count = failures.pop(ip, 0)
                if count > self.failed_login_threshold:
                    findings.append({
                        "type": "successful_login_after_failures",
                        "ip_address": ip,
                        "count": count,
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    })
        return findings


def main(argv=None):
    """Command-line entry point. Returns a process exit code."""
    parser = argparse.ArgumentParser(
        description="Detect suspicious failed-login activity in a JSON Lines security log."
    )
    parser.add_argument(
        "log_file",
        nargs="?",
        default="security_logs.json",
        help="path to the JSON Lines log file (default: security_logs.json)",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=5,
        help="flag IPs with more than this many failed logins (default: 5)",
    )
    args = parser.parse_args(argv)

    analyzer = SecurityLogAnalyzer(failed_login_threshold=args.threshold)
    print("Starting security log analysis...")

    if not analyzer.load_log_file(args.log_file):
        return 1
    print("Log file loaded successfully!")

    try:
        anomalies = analyzer.detect_basic_anomalies()
    except ValueError as e:
        print(f"Error analyzing log file: {e}")
        return 1

    if anomalies:
        print("\nDetected Anomalies:")
        for anomaly in anomalies:
            print(f"\nSuspicious activity from IP: {anomaly['ip_address']}")
            if anomaly["type"] == "successful_login_after_failures":
                print("Login SUCCEEDED after repeated failures: check this account")
            print(f"Number of failed attempts: {anomaly['count']}")
            print(f"Detected at: {anomaly['timestamp']}")
    else:
        print("\nNo anomalies detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())

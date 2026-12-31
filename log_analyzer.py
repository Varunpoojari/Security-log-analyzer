import argparse
import contextlib
import json
import math
import numbers
import sys
from collections import Counter, deque
from datetime import datetime, timedelta, timezone

import pandas as pd

REQUIRED_COLUMNS = ("event_type", "status", "source_ip")


def _is_single_ip(value):
    """Whether a source_ip names one address, so events can be grouped by it.

    Missing values do not, and neither do the lists or objects that some
    systems log for forwarded requests. Nor does a number too large to hold,
    such as 1e999: every one of them reads as infinity, so they would be
    grouped together, and infinity cannot be written back out as JSON.
    """
    if isinstance(value, float) and math.isinf(value):
        return False
    return pd.api.types.is_scalar(value) and pd.notna(value)


class SecurityLogAnalyzer:
    """
    A basic security log analyzer that can detect simple anomalies in log files.
    This class will grow more sophisticated as we add more features.
    """

    def __init__(self, failed_login_threshold=5, window_minutes=None, account_ip_threshold=3):
        """
        Initialize the analyzer with basic settings

        Args:
            failed_login_threshold (int): An IP address is flagged when it has
                more than this many failed login attempts.
            window_minutes (float): If given, only failures that fall within
                this many minutes of each other are counted together. By
                default all failures in the log are counted.
            account_ip_threshold (int): An account is flagged when logins to it
                failed from more than this many different IP addresses.
        """
        # A negative threshold would flag every IP and account with a single
        # failure, and report successful logins after "0 failed attempts"
        for name, value in (
            ("failed_login_threshold", failed_login_threshold),
            ("account_ip_threshold", account_ip_threshold),
        ):
            if not isinstance(value, numbers.Integral) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a whole number of 0 or more")
        self.log_data = None
        self.anomalies = []
        self.failed_login_threshold = failed_login_threshold
        self.account_ip_threshold = account_ip_threshold
        if window_minutes is not None and not 0 < window_minutes < float("inf"):
            raise ValueError("window_minutes must be a positive number")
        self.window = (
            None if window_minutes is None else timedelta(minutes=window_minutes)
        )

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
                    except (ValueError, RecursionError):
                        # Valid JSON that Python cannot hold: an integer longer
                        # than the int_max_str_digits limit (4300 digits), or
                        # arrays and objects nested too deeply to decode
                        print(
                            f"Error loading log file: line {line_number} has a "
                            f"number too long or values nested too deeply to read"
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
        - accounts whose logins fail from many IP addresses, which suggests an
          attack spread out to keep each address under the threshold. This
          needs a "username" in the log; events without one are skipped.

        Each call re-analyzes the loaded data and replaces the previous
        findings, so calling it more than once does not duplicate anomalies.

        Returns:
            list[dict]: The detected anomalies, or the string
            "No log data loaded" if no log file has been loaded.

        Raises:
            ValueError: If the log data has entries but is missing a column
                the analysis needs, or a time window is set and a login event
                has no readable timestamp.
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
            & self.log_data["source_ip"].map(_is_single_ip)
        ]

        # Group by IP address to find suspicious activity
        if self.window is None:
            ip_counts = failed_logins["source_ip"].value_counts()
        else:
            ip_counts = self._busiest_window_counts()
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
        self.anomalies.extend(self._accounts_attacked_from_many_ips())
        return self.anomalies

    def _events_in_time_order(self):
        """Login events paired with their times, in time order.

        If any timestamp is unreadable the events stay in file order with no
        times, unless a time window is set, which cannot work without them.
        """
        logins = self.log_data[self.log_data["event_type"] == "login_attempt"]
        times = None
        if "timestamp" in logins.columns:
            times = pd.to_datetime(
                logins["timestamp"], errors="coerce", utc=True, format="ISO8601"
            )
        if times is None or times.isna().any():
            if self.window is not None and not logins.empty:
                raise ValueError(
                    "A time window needs a readable timestamp on every login event"
                )
            return [(None, event) for event in logins.to_dict("records")]
        order = times.sort_values(kind="stable").index
        return list(zip(times.loc[order], logins.loc[order].to_dict("records")))

    def _count_failure(self, recent, when):
        """Add a failure to an IP's recent ones, dropping any outside the window."""
        recent.append(when)
        if self.window is not None:
            while when - recent[0] > self.window:
                recent.popleft()
        return len(recent)

    def _busiest_window_counts(self):
        """For each IP, the most failures seen within one time window."""
        recent, busiest = {}, {}
        for when, event in self._events_in_time_order():
            if event["status"] == "failed" and _is_single_ip(event["source_ip"]):
                ip = event["source_ip"]
                count = self._count_failure(recent.setdefault(ip, deque()), when)
                busiest[ip] = max(busiest.get(ip, 0), count)
        return pd.Series(busiest, dtype="int64").sort_values(ascending=False)

    def _successes_after_failures(self):
        """Successful logins preceded by more failures than the threshold."""
        failures = {}
        findings = []
        for when, event in self._events_in_time_order():
            ip, status = event["source_ip"], event["status"]
            # An event with no single source IP cannot be tied to a run of failures
            # from one address, and grouping all of them under one missing
            # value would report a run that no single client made.
            if not _is_single_ip(ip):
                continue
            if status == "failed":
                self._count_failure(failures.setdefault(ip, deque()), when)
            elif status == "success":
                # A success ends the run, so each one is judged on its own
                recent = failures.pop(ip, ())
                if self.window is not None:
                    recent = [t for t in recent if when - t <= self.window]
                count = len(recent)
                if count > self.failed_login_threshold:
                    account = event.get("username")
                    findings.append({
                        "type": "successful_login_after_failures",
                        "ip_address": ip,
                        "count": count,
                        # Which login succeeded, so it can be found and checked
                        "login_time": None if when is None else when.isoformat(),
                        "username": account if isinstance(account, str) else None,
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    })
        return findings

    def _accounts_attacked_from_many_ips(self):
        """Accounts with failed logins from more IPs than the threshold."""
        if "username" not in self.log_data.columns:
            return []
        recent = {}  # account -> failures as (time, ip), oldest first
        seen = {}  # account -> failures per IP among the recent ones
        worst = {}  # account -> (number of IPs, number of failures)
        for when, event in self._events_in_time_order():
            account, ip = event["username"], event["source_ip"]
            if event["status"] != "failed" or not isinstance(account, str):
                continue
            if not _is_single_ip(ip):
                continue
            failures = recent.setdefault(account, deque())
            ips = seen.setdefault(account, Counter())
            failures.append((when, ip))
            ips[ip] += 1
            while self.window is not None and when - failures[0][0] > self.window:
                old_ip = failures.popleft()[1]
                ips[old_ip] -= 1
                if not ips[old_ip]:
                    del ips[old_ip]
            worst[account] = max(worst.get(account, (0, 0)), (len(ips), len(failures)))

        return [
            {
                "type": "distributed_login_attempts",
                "username": account,
                "ip_count": ip_count,
                "count": count,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            for account, (ip_count, count) in sorted(worst.items(), key=lambda i: i[1], reverse=True)
            if ip_count > self.account_ip_threshold
        ]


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
    parser.add_argument(
        "-w",
        "--window",
        type=float,
        metavar="MINUTES",
        help="only count failures that happen within this many minutes",
    )
    parser.add_argument(
        "-a",
        "--account-ips",
        type=int,
        default=3,
        metavar="COUNT",
        help="flag accounts with failed logins from more than this many IPs (default: 3)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the anomalies as a JSON array on stdout, for a SIEM or script; "
        "progress and error messages go to stderr",
    )
    args = parser.parse_args(argv)
    if args.threshold < 0:
        parser.error("--threshold must be 0 or more")
    if args.account_ips < 0:
        parser.error("--account-ips must be 0 or more")
    if args.window is not None and not 0 < args.window < float("inf"):
        parser.error("--window must be a positive number")

    analyzer = SecurityLogAnalyzer(
        failed_login_threshold=args.threshold,
        window_minutes=args.window,
        account_ip_threshold=args.account_ips,
    )
    # With --json, stdout carries only the JSON so it can be piped or parsed
    messages = sys.stderr if args.json else sys.stdout
    with contextlib.redirect_stdout(messages):
        print("Starting security log analysis...")

        if not analyzer.load_log_file(args.log_file):
            return 1
        print("Log file loaded successfully!")

        try:
            anomalies = analyzer.detect_basic_anomalies()
        except ValueError as e:
            print(f"Error analyzing log file: {e}")
            return 1

    if args.json:
        # json.dumps escapes control characters, so client-chosen usernames
        # cannot carry terminal codes through this path either
        print(json.dumps(anomalies, indent=2))
    elif anomalies:
        print("\nDetected Anomalies:")
        for anomaly in anomalies:
            if anomaly["type"] == "distributed_login_attempts":
                # Usernames are chosen by the client: !a escapes terminal codes
                print(f"\nAccount attacked from many IPs: {anomaly['username']!a}")
                print(f"Number of source IPs: {anomaly['ip_count']}")
            else:
                # Forwarded addresses can be client-chosen too: escape terminal
                # codes, but without the quotes !a would add to a plain address
                ip = str(anomaly["ip_address"]).encode("unicode_escape").decode("ascii")
                print(f"\nSuspicious activity from IP: {ip}")
            if anomaly["type"] == "successful_login_after_failures":
                print("Login SUCCEEDED after repeated failures: check this account")
                if anomaly["username"] is not None:
                    # Usernames are chosen by the client: !a escapes terminal codes
                    print(f"Account: {anomaly['username']!a}")
                if anomaly["login_time"] is not None:
                    print(f"Successful login at: {anomaly['login_time']}")
            print(f"Number of failed attempts: {anomaly['count']}")
            print(f"Detected at: {anomaly['timestamp']}")
    else:
        print("\nNo anomalies detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())

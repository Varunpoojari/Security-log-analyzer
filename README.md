# Security Log Anomaly Detector

A Python-based security log analyzer that detects anomalies in security logs. This tool helps identify suspicious patterns such as multiple failed login attempts from the same IP address.

## Features

- Load and parse JSON-formatted security logs
- Detect suspicious login patterns
- Flag a successful login that follows repeated failures from the same IP (likely a guessed password); the finding names the account (when the log has a `username`) and the time of the successful login
- Flag an account whose logins fail from many different IPs (an attack spread out to stay under the per-IP threshold)
- Identify potential security threats
- Simple and extensible design

## Setup

1. Clone the repository:
```bash
git clone https://github.com/Varunpoojari/security-log-analyzer.git
cd security-log-analyzer
```

2. Create and activate virtual environment:
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. Install dependencies:
```bash
pip install pandas
```

## Usage

1. Prepare your log file in JSON Lines format (one JSON object per line) and save it as `security_logs.json` — the included file is a working example
2. Run the analyzer:
```bash
python log_analyzer.py                      # analyzes security_logs.json
python log_analyzer.py path/to/logs.json -t 10   # custom file and threshold
python log_analyzer.py -w 10                     # failures within 10 minutes
python log_analyzer.py --json > findings.json    # machine-readable output
```

## Configuration

An IP address is flagged when it has more than 5 failed login attempts. Change the threshold when you create the analyzer:

```python
from log_analyzer import SecurityLogAnalyzer

analyzer = SecurityLogAnalyzer(failed_login_threshold=10)
analyzer.load_log_file("security_logs.json")
anomalies = analyzer.detect_basic_anomalies()
```

By default every failure in the log counts, however far apart. Set a time window (`--window MINUTES`, or `window_minutes=`) to flag only bursts, so that a few mistyped passwords spread over weeks are not reported. A window needs an ISO 8601 timestamp on every login event.

An account is flagged when its logins fail from more than 3 different IP addresses (`--account-ips COUNT`, or `account_ip_threshold=`). The time window applies here too. This check needs a `username` in the log events; events without one are skipped.

`detect_basic_anomalies()` re-analyzes the loaded data each time it is called, so calling it again does not duplicate findings. Blank lines in the log file are ignored, and an invalid JSON line is reported with its line number.

## Running the Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Sample Log Format

Each log entry should be a JSON object with the following structure:
```json
{
    "timestamp": "2024-02-02T10:00:00",
    "event_type": "login_attempt",
    "source_ip": "192.168.1.100",
    "username": "alice",
    "status": "failed"
}
```

`source_ip` must be a single address: an event where it is missing, a list, an object or a number too large to hold (such as `1e999`) is skipped, and the rest of the log is still analyzed. `username` is optional. `timestamp` is needed only when a time window is set.

import json

import pytest

from log_analyzer import SecurityLogAnalyzer, main


def event(ip="10.0.0.1", status="failed", event_type="login_attempt"):
    return {
        "timestamp": "2024-02-02T10:00:00",
        "event_type": event_type,
        "source_ip": ip,
        "status": status,
    }


def write_logs(path, events, trailing=""):
    path.write_text("\n".join(json.dumps(e) for e in events) + trailing)
    return str(path)


@pytest.fixture
def loaded(tmp_path):
    """Build an analyzer loaded with the given events."""

    def _loaded(events, **kwargs):
        analyzer = SecurityLogAnalyzer(**kwargs)
        assert analyzer.load_log_file(write_logs(tmp_path / "logs.json", events))
        return analyzer

    return _loaded


def test_sample_log_flags_the_attacking_ip():
    analyzer = SecurityLogAnalyzer()
    assert analyzer.load_log_file("security_logs.json")

    anomalies = analyzer.detect_basic_anomalies()

    assert len(anomalies) == 1
    assert anomalies[0]["type"] == "suspicious_login_attempts"
    assert anomalies[0]["ip_address"] == "192.168.1.100"
    assert anomalies[0]["count"] == 6


def test_threshold_is_exclusive(loaded):
    at_threshold = loaded([event() for _ in range(5)])
    over_threshold = loaded([event() for _ in range(6)])

    assert at_threshold.detect_basic_anomalies() == []
    assert len(over_threshold.detect_basic_anomalies()) == 1


def test_custom_threshold(loaded):
    analyzer = loaded([event() for _ in range(3)], failed_login_threshold=2)

    anomalies = analyzer.detect_basic_anomalies()

    assert [a["count"] for a in anomalies] == [3]


def test_only_failed_login_attempts_are_counted(loaded):
    events = (
        [event(status="success") for _ in range(10)]
        + [event(event_type="file_access") for _ in range(10)]
        + [event() for _ in range(3)]
    )

    assert loaded(events).detect_basic_anomalies() == []


def test_failures_are_counted_per_ip(loaded):
    events = (
        [event(ip="10.0.0.1") for _ in range(6)]
        + [event(ip="10.0.0.2") for _ in range(7)]
        + [event(ip="10.0.0.3") for _ in range(4)]
    )

    anomalies = loaded(events).detect_basic_anomalies()

    assert {a["ip_address"]: a["count"] for a in anomalies} == {
        "10.0.0.1": 6,
        "10.0.0.2": 7,
    }


def test_count_is_a_plain_int_and_results_are_json_serializable(loaded):
    anomalies = loaded([event() for _ in range(6)]).detect_basic_anomalies()

    assert type(anomalies[0]["count"]) is int
    json.dumps(anomalies)


def test_calling_detect_twice_does_not_duplicate_anomalies(loaded):
    analyzer = loaded([event() for _ in range(6)])

    analyzer.detect_basic_anomalies()
    second = analyzer.detect_basic_anomalies()

    assert len(second) == 1
    assert len(analyzer.anomalies) == 1


def test_detect_before_loading_returns_message():
    assert SecurityLogAnalyzer().detect_basic_anomalies() == "No log data loaded"


def test_blank_lines_are_ignored(tmp_path):
    path = write_logs(tmp_path / "logs.json", [event() for _ in range(6)], trailing="\n\n")
    analyzer = SecurityLogAnalyzer()

    assert analyzer.load_log_file(path)
    assert len(analyzer.detect_basic_anomalies()) == 1


def test_invalid_json_reports_the_line_number(tmp_path, capsys):
    path = tmp_path / "logs.json"
    path.write_text(json.dumps(event()) + "\n{not json}\n")
    analyzer = SecurityLogAnalyzer()

    assert analyzer.load_log_file(str(path)) is False
    assert "line 2" in capsys.readouterr().out


@pytest.mark.parametrize(
    "value",
    ["1" * 5000, "[" * 100000 + "]" * 100000],
    ids=["integer-too-long", "nested-too-deeply"],
)
def test_json_too_large_to_decode_reports_the_line_number(tmp_path, capsys, value):
    path = tmp_path / "logs.json"
    line = '{"event_type": "login_attempt", "status": "failed", "source_ip": %s}'
    path.write_text(json.dumps(event()) + "\n" + line % value + "\n")

    assert main([str(path)]) == 1
    assert "line 2 has a number too long or values nested too deeply" in capsys.readouterr().out


def test_missing_file_returns_false(tmp_path, capsys):
    analyzer = SecurityLogAnalyzer()

    assert analyzer.load_log_file(str(tmp_path / "nope.json")) is False
    assert "Error loading log file" in capsys.readouterr().out


def test_empty_file_has_no_anomalies(tmp_path):
    path = tmp_path / "logs.json"
    path.write_text("")
    analyzer = SecurityLogAnalyzer()

    assert analyzer.load_log_file(str(path))
    assert analyzer.detect_basic_anomalies() == []


def test_missing_required_column_raises_clear_error(tmp_path):
    path = tmp_path / "logs.json"
    path.write_text(json.dumps({"timestamp": "t", "message": "hello"}) + "\n")
    analyzer = SecurityLogAnalyzer()
    assert analyzer.load_log_file(str(path))

    with pytest.raises(ValueError, match="missing required column.*event_type"):
        analyzer.detect_basic_anomalies()


def test_cli_threshold_option(tmp_path, capsys):
    path = write_logs(tmp_path / "logs.json", [event() for _ in range(3)])

    assert main([path]) == 0
    assert "No anomalies detected" in capsys.readouterr().out

    assert main([path, "--threshold", "2"]) == 0
    assert "Suspicious activity from IP: 10.0.0.1" in capsys.readouterr().out


def test_cli_returns_error_for_missing_file(tmp_path):
    assert main([str(tmp_path / "missing.json")]) == 1


def test_cli_returns_error_for_missing_columns(tmp_path):
    path = write_logs(tmp_path / "logs.json", [{"event_type": "login_attempt"}])
    assert main([path]) == 1


def test_invalid_utf8_does_not_stop_the_analysis(tmp_path):
    lines = [json.dumps(event()).encode() for _ in range(6)]
    lines.append(b'{"event_type": "login_attempt", "status": "failed", '
                 b'"source_ip": "10.0.0.1", "user": "\xff\xfe"}')
    path = tmp_path / "logs.json"
    path.write_bytes(b"\n".join(lines))
    analyzer = SecurityLogAnalyzer()

    assert analyzer.load_log_file(str(path))
    assert analyzer.detect_basic_anomalies()[0]["count"] == 7


@pytest.mark.parametrize("line", ["5", '"text"', "[1, 2]", "null"])
def test_a_line_that_is_not_an_object_is_rejected(tmp_path, capsys, line):
    path = tmp_path / "logs.json"
    path.write_text(json.dumps(event()) + "\n" + line)

    assert not SecurityLogAnalyzer().load_log_file(str(path))
    assert "line 2 is not a JSON object" in capsys.readouterr().out


def timed(minute, status, ip="10.0.0.1"):
    return {**event(ip=ip, status=status), "timestamp": f"2024-02-02T10:{minute:02d}:00"}


def successes(anomalies):
    return [a for a in anomalies if a["type"] == "successful_login_after_failures"]


def test_success_after_many_failures_is_flagged(loaded):
    events = [timed(m, "failed") for m in range(6)] + [timed(6, "success")]

    found = successes(loaded(events).detect_basic_anomalies())

    assert [(a["ip_address"], a["count"]) for a in found] == [("10.0.0.1", 6)]


def test_success_finding_names_the_login_and_account(loaded):
    events = [timed(m, "failed") for m in range(6)]
    events.append({**timed(8, "success"), "username": "alice"})

    [found] = successes(loaded(events).detect_basic_anomalies())

    assert found["login_time"] == "2024-02-02T10:08:00+00:00"
    assert found["username"] == "alice"
    json.dumps(found)


def test_success_finding_without_times_or_username(loaded):
    events = [event() for _ in range(6)] + [{**event(status="success"), "timestamp": "?"}]

    [found] = successes(loaded(events).detect_basic_anomalies())

    assert found["login_time"] is None
    assert found["username"] is None


def test_cli_prints_the_compromised_login(tmp_path, capsys):
    events = [timed(m, "failed") for m in range(6)]
    events.append({**timed(8, "success"), "username": "bob\x1b[2J"})

    assert main([write_logs(tmp_path / "logs.json", events)]) == 0

    out = capsys.readouterr().out
    assert "Account: 'bob\\x1b[2J'" in out
    assert "Successful login at: 2024-02-02T10:08:00+00:00" in out


def test_order_comes_from_timestamps_not_file_position(loaded):
    events = [timed(6, "success")] + [timed(m, "failed") for m in range(6)]

    assert len(successes(loaded(events).detect_basic_anomalies())) == 1


def test_success_before_the_failures_is_not_flagged(loaded):
    events = [timed(0, "success")] + [timed(m, "failed") for m in range(1, 7)]

    assert not successes(loaded(events).detect_basic_anomalies())


def test_an_earlier_success_resets_the_failure_count(loaded):
    events = [timed(m, "failed") for m in range(3)] + [timed(3, "success")]
    events += [timed(m, "failed") for m in range(4, 7)] + [timed(7, "success")]

    assert not successes(loaded(events).detect_basic_anomalies())


def minutes_apart(step, statuses):
    return [timed(i * step, status) for i, status in enumerate(statuses)]


def test_window_ignores_failures_spread_over_time(loaded):
    events = minutes_apart(9, ["failed"] * 6 + ["success"])

    assert loaded(events).detect_basic_anomalies()
    assert not loaded(events, window_minutes=10).detect_basic_anomalies()


def test_window_flags_a_burst_and_reports_its_size(loaded):
    events = [timed(0, "failed")] + [timed(30 + m, "failed") for m in range(6)]
    events.append(timed(37, "success"))

    found = loaded(events, window_minutes=10).detect_basic_anomalies()

    assert [(a["type"], a["count"]) for a in found] == [
        ("suspicious_login_attempts", 6),
        ("successful_login_after_failures", 6),
    ]


def test_window_does_not_link_a_late_success_to_old_failures(loaded):
    events = [timed(m, "failed") for m in range(6)] + [timed(50, "success")]

    found = loaded(events, window_minutes=10).detect_basic_anomalies()

    assert not successes(found)


def test_window_needs_readable_timestamps(loaded):
    events = [dict(event(), timestamp="not a time")]

    with pytest.raises(ValueError, match="timestamp"):
        loaded(events, window_minutes=10).detect_basic_anomalies()


@pytest.mark.parametrize("window", [0, -1, float("nan"), float("inf")])
def test_window_must_be_positive(window):
    with pytest.raises(ValueError):
        SecurityLogAnalyzer(window_minutes=window)


@pytest.mark.parametrize("option", ["failed_login_threshold", "account_ip_threshold"])
@pytest.mark.parametrize("value", [-1, 2.5, None, True])
def test_thresholds_must_be_whole_numbers_of_zero_or_more(option, value):
    with pytest.raises(ValueError, match=option):
        SecurityLogAnalyzer(**{option: value})


@pytest.mark.parametrize("option", ["--threshold", "--account-ips"])
def test_cli_rejects_negative_thresholds(tmp_path, capsys, option):
    path = write_logs(tmp_path / "logs.json", [event(), event(status="success")])

    with pytest.raises(SystemExit) as exit_info:
        main([path, option, "-1"])
    assert exit_info.value.code == 2
    assert f"{option} must be 0 or more" in capsys.readouterr().err


def test_threshold_of_zero_flags_a_single_failure(loaded):
    anomalies = loaded([event()], failed_login_threshold=0).detect_basic_anomalies()

    assert [(a["type"], a["count"]) for a in anomalies] == [("suspicious_login_attempts", 1)]


def account_failures(ips, username="alice", minutes_apart=1):
    return [
        {**event(ip=ip), "username": username,
         "timestamp": f"2024-02-02T{10 + i * minutes_apart // 60:02}:{i * minutes_apart % 60:02}:00"}
        for i, ip in enumerate(ips)
    ]


def test_account_attacked_from_many_ips_is_flagged(loaded):
    ips = [f"10.0.0.{n}" for n in range(4)]
    anomalies = loaded(account_failures(ips + ips[:1])).detect_basic_anomalies()

    assert [(a["type"], a["username"], a["ip_count"], a["count"]) for a in anomalies] == [
        ("distributed_login_attempts", "alice", 4, 5)
    ]


def test_account_ip_threshold_is_exclusive_and_counts_distinct_ips(loaded):
    events = account_failures(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.1"])

    assert loaded(events).detect_basic_anomalies() == []
    assert len(loaded(events, account_ip_threshold=2).detect_basic_anomalies()) == 1


def test_different_accounts_are_not_added_together(loaded):
    events = [e for n in range(4) for e in account_failures([f"10.0.0.{n}"], username=f"user{n}")]

    assert loaded(events).detect_basic_anomalies() == []


def test_window_applies_to_attacked_accounts(loaded):
    ips = [f"10.0.0.{n}" for n in range(4)]
    spread = account_failures(ips, minutes_apart=20)
    burst = account_failures(ips, minutes_apart=3)

    assert loaded(spread, window_minutes=10).detect_basic_anomalies() == []
    assert len(loaded(burst, window_minutes=10).detect_basic_anomalies()) == 1


def test_events_without_a_username_are_skipped(loaded):
    events = [event(ip=f"10.0.0.{n}") for n in range(5)]
    mixed = events + account_failures(["10.0.0.9"]) + [{**event(), "username": ["x"]}]

    assert loaded(events).detect_basic_anomalies() == []
    assert loaded(mixed).detect_basic_anomalies() == []


def test_events_without_a_source_ip_are_skipped(loaded):
    # Failures with no address cannot be tied to one client, so a success
    # that follows them is not a run of guesses from a single IP.
    missing = [event(ip=None) for _ in range(6)] + [event(ip=None, status="success")]

    assert loaded(missing).detect_basic_anomalies() == []
    assert loaded(missing, window_minutes=10).detect_basic_anomalies() == []


@pytest.mark.parametrize("window", [None, 10])
@pytest.mark.parametrize("bad_ip", [["10.0.0.9"], ["10.0.0.8", "10.0.0.9"], {"v4": "10.0.0.9"}])
def test_a_malformed_source_ip_does_not_stop_the_analysis(loaded, bad_ip, window):
    # Forwarded-for fields are often logged as a list. One such event must not
    # hide the attack recorded in the rest of the log.
    attack = [timed(m, "failed") for m in range(6)] + [timed(7, "success")]
    malformed = [
        {**timed(8, status), "source_ip": bad_ip, "username": "alice"}
        for status in ("failed", "success")
    ]

    anomalies = loaded(attack + malformed, window_minutes=window).detect_basic_anomalies()

    assert [(a["type"], a["count"]) for a in anomalies] == [
        ("suspicious_login_attempts", 6),
        ("successful_login_after_failures", 6),
    ]


def test_a_real_ip_is_still_flagged_alongside_events_without_one(loaded):
    events = [event(ip=None) for _ in range(6)]
    events += [event() for _ in range(6)] + [event(status="success")]

    anomalies = loaded(events).detect_basic_anomalies()

    assert [(a["type"], a["ip_address"], a["count"]) for a in anomalies] == [
        ("suspicious_login_attempts", "10.0.0.1", 6),
        ("successful_login_after_failures", "10.0.0.1", 6),
    ]


def test_cli_escapes_terminal_codes_in_usernames(tmp_path, capsys):
    events = account_failures([f"10.0.0.{n}" for n in range(3)], username="a\x1b[2Jb")

    assert main([write_logs(tmp_path / "logs.json", events), "--account-ips", "2"]) == 0

    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "Number of source IPs: 3" in out


def test_cli_escapes_terminal_codes_in_source_ips(tmp_path, capsys):
    # Systems behind a proxy often log a client-supplied forwarded address
    ip = "10.0.0.1\x1b[2J\x1b]0;owned\x07"
    events = [timed(m, "failed", ip=ip) for m in range(6)]
    events.append(timed(8, "success", ip=ip))

    assert main([write_logs(tmp_path / "logs.json", events)]) == 0

    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "Suspicious activity from IP: 10.0.0.1\\x1b[2J" in out


def test_cli_json_output_is_parseable_and_alone_on_stdout(tmp_path, capsys):
    events = [timed(m, "failed") for m in range(6)]
    events.append({**timed(8, "success"), "username": "bob\x1b[2J"})

    assert main([write_logs(tmp_path / "logs.json", events), "--json"]) == 0

    captured = capsys.readouterr()
    anomalies = json.loads(captured.out)
    assert [a["type"] for a in anomalies] == [
        "suspicious_login_attempts",
        "successful_login_after_failures",
    ]
    assert anomalies[1]["username"] == "bob\x1b[2J"
    assert anomalies[1]["login_time"] == "2024-02-02T10:08:00+00:00"
    assert "\x1b" not in captured.out
    assert "Starting security log analysis" in captured.err


@pytest.mark.parametrize("window", [[], ["--window", "10"]])
def test_cli_json_output_stays_valid_for_an_out_of_range_source_ip(tmp_path, capsys, window):
    # 1e999 is a valid JSON number that Python reads as infinity, which
    # json.dumps would write as the non-standard token Infinity
    lines = [json.dumps(timed(m, "failed")) for m in range(6)]
    lines += [json.dumps(timed(m, "failed", ip=0)).replace(" 0,", " 1e999,") for m in range(6)]
    (tmp_path / "logs.json").write_text("\n".join(lines))

    assert main([str(tmp_path / "logs.json"), "--json", *window]) == 0

    def reject(token):
        raise ValueError(f"not valid JSON: {token}")

    anomalies = json.loads(capsys.readouterr().out, parse_constant=reject)
    assert [(a["type"], a["ip_address"]) for a in anomalies] == [
        ("suspicious_login_attempts", "10.0.0.1"),
    ]


def test_cli_json_output_without_anomalies_is_an_empty_array(tmp_path, capsys):
    assert main([write_logs(tmp_path / "logs.json", [event()]), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_cli_json_errors_go_to_stderr(tmp_path, capsys):
    assert main([str(tmp_path / "missing.json"), "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Error loading log file" in captured.err

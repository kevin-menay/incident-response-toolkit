"""
Tests for LogAnalyzer
"""

import pytest
from irt.analyzers.log_analyzer import LogAnalyzer, BRUTE_FORCE_THRESHOLD


SAMPLE_AUTH_LOG = """
Jan 15 14:22:01 webserver sshd[12345]: Failed password for root from 192.168.1.50 port 22 ssh2
Jan 15 14:22:03 webserver sshd[12346]: Failed password for root from 192.168.1.50 port 22 ssh2
Jan 15 14:22:05 webserver sshd[12347]: Failed password for admin from 192.168.1.50 port 22 ssh2
Jan 15 14:22:07 webserver sshd[12348]: Invalid user oracle from 10.0.0.1 port 54321
Jan 15 14:22:10 webserver sshd[12349]: Accepted publickey for deploy from 172.16.0.5 port 43210 ssh2
Jan 15 14:23:01 webserver sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/systemctl restart nginx
Jan 15 14:25:11 webserver sudo: pam_unix(sudo:auth): authentication failure; logname= uid=1001 euid=0 tty=/dev/pts/0 ruser=bob
Jan 15 14:30:00 webserver useradd[9999]: new user: name=backdoor, UID=0, GID=0
"""


def make_analyzer(log_text: str) -> LogAnalyzer:
    analyzer = LogAnalyzer()
    analyzer.analyze_text(log_text)
    return analyzer


class TestBasicParsing:
    def test_detects_ssh_failures(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        ssh_events = [e for e in a.events if e["event_type"] == "ssh_failed"]
        assert len(ssh_events) >= 3

    def test_detects_accepted_login(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        accepted = [e for e in a.events if e["event_type"] == "ssh_accepted"]
        assert len(accepted) == 1
        assert accepted[0]["username"] == "deploy"
        assert accepted[0]["source_ip"] == "172.16.0.5"

    def test_detects_invalid_user(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        invalid = [e for e in a.events if e["event_type"] == "ssh_invalid_user"]
        assert len(invalid) >= 1

    def test_detects_sudo_command(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        sudo = [e for e in a.events if e["event_type"] == "sudo_command"]
        assert len(sudo) >= 1
        assert sudo[0]["username"] == "alice"

    def test_detects_sudo_failure(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        sudo_fail = [e for e in a.events if e["event_type"] == "sudo_auth_failure"]
        assert len(sudo_fail) >= 1

    def test_detects_new_user(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        user_added = [e for e in a.events if e["event_type"] == "user_added"]
        assert len(user_added) >= 1
        assert user_added[0]["username"] == "backdoor"


class TestBruteForceDetection:
    def test_no_brute_force_below_threshold(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        # Only 3 failures from one IP — below default threshold of 10
        brute = a.detect_brute_force()
        assert brute == []

    def test_detects_brute_force_above_threshold(self):
        # Generate enough failures to trigger detection
        lines = "\n".join(
            f"Jan 15 14:00:{i:02d} srv sshd[{i}]: Failed password for root from 1.2.3.4 port 22 ssh2"
            for i in range(BRUTE_FORCE_THRESHOLD + 5)
        )
        a = make_analyzer(lines)
        brute = a.detect_brute_force()
        assert len(brute) == 1
        assert brute[0]["ip"] == "1.2.3.4"
        assert brute[0]["attempt_count"] >= BRUTE_FORCE_THRESHOLD

    def test_brute_force_severity_critical_for_50_plus(self):
        lines = "\n".join(
            f"Jan 15 14:00:{i % 60:02d} srv sshd[{i}]: Failed password for root from 5.5.5.5 port 22 ssh2"
            for i in range(55)
        )
        a = make_analyzer(lines)
        brute = a.detect_brute_force()
        assert brute[0]["severity"] == "critical"


class TestSummary:
    def test_summary_structure(self):
        a = make_analyzer(SAMPLE_AUTH_LOG)
        summary = a.summarize()
        assert "total_lines_parsed" in summary
        assert "total_events_found" in summary
        assert "event_type_counts" in summary
        assert "severity_counts" in summary
        assert "brute_force_ips" in summary
        assert "top_source_ips" in summary

    def test_top_source_ips(self):
        lines = "\n".join(
            f"Jan 15 14:00:{i:02d} srv sshd[{i}]: Failed password for root from 9.9.9.9 port 22 ssh2"
            for i in range(15)
        )
        a = make_analyzer(lines)
        top = a.get_top_source_ips(n=1)
        assert top[0][0] == "9.9.9.9"
        assert top[0][1] == 15

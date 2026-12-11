"""Тесты разбора логов Suricata."""

import json

from threatmon.sources import suricata


def test_broken_lines_are_skipped(tmp_path):
    log_file = tmp_path / "eve.json"
    log_file.write_text(
        json.dumps({"event_type": "alert", "src_ip": "1.2.3.4", "alert": {"signature": "x", "severity": 2}}) + "\n"
        + '{"event_type": "alert", "src_ip": "5.6.7.8"\n'  # обрезанная строка, как после аварийной остановки
        + json.dumps({"event_type": "dns", "src_ip": "10.0.0.1", "dns": {"rrname": "example.org"}}) + "\n",
        encoding="utf-8",
    )

    events, broken = suricata.load_events(log_file)

    assert len(events) == 2
    assert broken == 1


def test_missing_file_does_not_raise(tmp_path):
    events, broken = suricata.load_events(tmp_path / "no-such-file.json")

    assert events == []
    assert broken == 0


def test_alert_keeps_cve_from_signature():
    events = [
        {
            "event_type": "alert",
            "src_ip": "45.155.205.233",
            "dest_ip": "10.1.5.10",
            "timestamp": "2026-12-08T10:00:00.000000+0300",
            "alert": {
                "signature": "ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228)",
                "severity": 1,
            },
        }
    ]

    alerts = suricata.extract_alerts(events)

    assert len(alerts) == 1
    assert alerts[0]["cve"] == "CVE-2021-44228"
    assert alerts[0]["severity"] == 1


def test_dns_names_are_normalised():
    events = [{"event_type": "dns", "src_ip": "10.1.5.23", "dns": {"rrname": "Example-DGA.NET.", "rrtype": "A"}}]

    queries = suricata.extract_dns(events)

    assert queries[0]["query"] == "example-dga.net"

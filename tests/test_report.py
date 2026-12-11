"""Тесты отчёта: JSON, CSV и графики действительно создаются."""

import json

import pandas as pd

from threatmon import report


def sample_threats() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "src_ip": "45.155.205.233",
                "events": 18,
                "alerts": 18,
                "dns_queries": 0,
                "dns_max_burst": 0,
                "max_severity": 1,
                "cves": "CVE-2021-44228",
                "signatures": "Log4j",
                "vt_malicious": 47,
                "vt_total": 72,
                "vt_score": 6.53,
                "max_cvss": 10.0,
                "cvss_factor": 10.0,
                "risk_score": 8.96,
                "risk_level": "критический",
                "sources": "suricata, virustotal:cache, vulners:api/cache",
            },
            {
                "src_ip": "10.1.5.11",
                "events": 8,
                "alerts": 0,
                "dns_queries": 8,
                "dns_max_burst": 2,
                "max_severity": 0,
                "cves": "",
                "signatures": "",
                "vt_malicious": 0,
                "vt_total": 0,
                "vt_score": 0.0,
                "max_cvss": 0.0,
                "cvss_factor": 0.0,
                "risk_score": 2.4,
                "risk_level": "низкий",
                "sources": "suricata",
            },
        ]
    )


def test_json_and_csv_are_written(tmp_path):
    threats = sample_threats()
    payload = report.build_report({"threats_total": 2}, threats, {"formula": "test"})

    json_path = report.save_json(payload, tmp_path / "report.json")
    csv_path = report.save_csv(threats, tmp_path / "report.csv")

    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["summary"]["threats_total"] == 2
    assert len(loaded["threats"]) == 2
    header = csv_path.read_text(encoding="utf-8").splitlines()[0]
    assert "risk_score" in header
    assert "45.155.205.233" in csv_path.read_text(encoding="utf-8")


def test_plots_are_created(tmp_path):
    threats = sample_threats()

    top_path = report.plot_top_ips(threats, tmp_path / "top_ips.png")
    levels_path = report.plot_risk_levels({"критический": 1, "высокий": 0, "средний": 0, "низкий": 1}, tmp_path / "risk_levels.png")

    for path in (top_path, levels_path):
        assert path.exists()
        assert path.stat().st_size > 5_000  # пустая картинка весит считанные байты

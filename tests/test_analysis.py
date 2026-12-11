"""Тесты анализа: факторы риска, корреляция источников, уровни."""

from threatmon import analysis


def test_risk_level_picks_correct_border():
    assert analysis.risk_level(9.4) == "критический"
    assert analysis.risk_level(6.0) == "высокий"
    assert analysis.risk_level(3.0) == "средний"
    assert analysis.risk_level(2.99) == "низкий"


def test_vt_factor_is_share_of_detections():
    report = {"malicious": 18, "suspicious": 0, "harmless": 54, "undetected": 0}

    score, malicious, total = analysis.vt_factor(report)

    assert malicious == 18
    assert total == 72
    assert score == 2.5


def test_frequency_factor_stops_at_ten():
    assert analysis.frequency_factor(0) == 0.0
    assert analysis.frequency_factor(5) == 5.0
    # дальше насыщения фактор не растёт, иначе один шумный адрес перекрывает всё
    assert analysis.frequency_factor(50) == 10.0


def test_risk_score_uses_documented_weights():
    score = analysis.risk_score(cvss_part=10.0, vt_part=5.0, freq_part=10.0)

    assert score == 8.5


def test_build_threats_correlates_logs_with_api():
    alerts = [
        {"src_ip": "45.155.205.233", "signature": "Log4j RCE (CVE-2021-44228)", "severity": 1, "cve": "CVE-2021-44228"},
        {"src_ip": "45.155.205.233", "signature": "Log4j RCE (CVE-2021-44228)", "severity": 1, "cve": "CVE-2021-44228"},
    ]
    dns_records = [{"src_ip": "45.155.205.233", "query": "a1.example-dga.net"} for _ in range(8)]
    vt_reports = {"45.155.205.233": {"malicious": 36, "suspicious": 0, "harmless": 36, "undetected": 0, "source": "cache"}}
    cve_reports = {"CVE-2021-44228": {"cvss": 10.0, "source": "cache"}}

    threats = analysis.build_threats(alerts, dns_records, vt_reports, cve_reports, dns_threshold=5)

    row = threats.iloc[0]
    assert row["src_ip"] == "45.155.205.233"
    assert row["events"] == 10
    assert row["max_cvss"] == 10.0
    assert row["vt_malicious"] == 36
    assert row["risk_level"] == "критический"
    # риск считается: 0.40*10 + 0.30*5.0 + 0.30*10 = 8.5
    assert row["risk_score"] == 8.5
    assert "virustotal:cache" in row["sources"]
    assert "vulners" in row["sources"]


def test_internal_ip_is_not_sent_to_virustotal():
    alerts = [{"src_ip": "10.1.5.23", "signature": "policy", "severity": 3, "cve": None}]
    vt_reports = {"10.1.5.23": {"malicious": 40, "suspicious": 0, "harmless": 0, "undetected": 0, "source": "api"}}

    threats = analysis.build_threats(alerts, [], vt_reports, {}, dns_threshold=5)

    assert threats.iloc[0]["vt_malicious"] == 0
    assert threats.iloc[0]["sources"] == "suricata"


def test_cvss_below_threshold_is_ignored():
    alerts = [{"src_ip": "193.32.162.91", "signature": "low", "severity": 2, "cve": "CVE-2018-15473"}]
    cve_reports = {"CVE-2018-15473": {"cvss": 5.3, "source": "cache"}}

    threats = analysis.build_threats(alerts, [], {}, cve_reports, dns_threshold=5, cvss_threshold=7.0)
    row = threats.iloc[0]

    # сама оценка CVE сохраняется в отчёт, но в расчёт риска не попадает
    assert row["max_cvss"] == 5.3
    assert row["cvss_factor"] == 0.0
    assert row["risk_level"] == "низкий"


def test_level_distribution_is_stable():
    threats = analysis.build_threats([], [{"src_ip": "1.1.1.1", "query": "a.example"}], {}, {})
    distribution = analysis.level_distribution(threats)

    assert list(distribution) == ["критический", "высокий", "средний", "низкий"]
    assert sum(distribution.values()) == len(threats)

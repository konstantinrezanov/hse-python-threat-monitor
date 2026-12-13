"""Тесты клиентов API: разбор ответов и офлайн-кэш.

Формат ответов взят из документации API, поэтому тесты проверяют именно
разбор реальной структуры, а не только собственную выдумку.
"""

import json

from threatmon.sources import virustotal, vulners

# ответ VirusTotal API v3 по адресу (структура из документации)
VT_PAYLOAD = {
    "data": {
        "type": "ip_address",
        "id": "45.155.205.233",
        "attributes": {
            "as_owner": "Cloud.ru (SberCloud), RU-CLOUDRU-20190919",
            "asn": 200350,
            "country": "RU",
            "reputation": -38,
            "last_analysis_date": 1765000000,
            "last_analysis_stats": {
                "harmless": 12,
                "malicious": 47,
                "suspicious": 3,
                "timeout": 0,
                "undetected": 10,
            },
        },
    }
}

# ответ Vulners API v3 на запрос по идентификатору
VULNERS_PAYLOAD = {
    "result": "OK",
    "data": {
        "documents": {
            "CVE-2021-44228": {
                "id": "CVE-2021-44228",
                "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
                "published": "2021-12-10T10:15:09",
                "cvss": {"score": 10.0},
            }
        }
    },
}


def test_virustotal_response_is_parsed():
    report = virustotal.parse_response(VT_PAYLOAD)

    assert report is not None
    assert report["malicious"] == 47
    assert report["undetected"] == 10
    assert report["as_owner"].startswith("Cloud.ru")
    assert report["country"] == "RU"
    assert report["reputation"] == -38


def test_virustotal_payload_without_attributes_gives_none():
    assert virustotal.parse_response({"data": {"type": "ip_address"}}) is None
    assert virustotal.parse_response({}) is None


def test_vulners_response_is_parsed():
    document = vulners.parse_documents(VULNERS_PAYLOAD, "CVE-2021-44228")

    assert document is not None
    assert document["cvss"] == 10.0
    assert "Log4Shell" in document["title"]


def test_vulners_rejected_request_gives_none():
    assert vulners.parse_documents({"result": "error"}, "CVE-2021-44228") is None
    assert vulners.parse_documents({"result": "OK", "data": {}}, "CVE-2021-44228") is None


def test_vulners_nested_cvss_shape_is_supported():
    body = {
        "result": "OK",
        "data": {"documents": {"CVE-2019-0708": {"id": "CVE-2019-0708", "cvss3": {"cvssV3": {"baseScore": 9.8}}}}},
    }

    document = vulners.parse_documents(body, "CVE-2019-0708")

    assert document is not None
    assert document["cvss"] == 9.8


def test_offline_client_reads_cache(tmp_path):
    cache_dir = tmp_path / "cache" / "virustotal"
    cache_dir.mkdir(parents=True)
    (cache_dir / "45.155.205.233.json").write_text(
        json.dumps({"malicious": 47, "suspicious": 3, "harmless": 12, "undetected": 10, "reputation": -38}),
        encoding="utf-8",
    )

    client = virustotal.VirusTotalClient(api_key=None, cache_dir=tmp_path / "cache", offline=True)
    report = client.ip_report("45.155.205.233")

    assert client.live is False
    assert report["source"] == "cache"
    assert report["malicious"] == 47


def test_client_without_key_and_cache_reports_none(tmp_path):
    client = virustotal.VirusTotalClient(api_key=None, cache_dir=tmp_path / "cache", offline=False)

    report = client.ip_report("203.0.113.7")

    assert report["source"] == "none"
    assert report["malicious"] == 0

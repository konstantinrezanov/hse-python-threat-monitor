"""Чтение логов Suricata в формате eve.json."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

log = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def load_events(path: Path) -> tuple[list[dict], int]:
    """Читает eve.json построчно.

    Suricata пишет по одному JSON на строку, и при аварийной остановке
    последняя строка часто оказывается обрезанной. Такие строки не должны
    ломать весь прогон, поэтому они просто пропускаются.
    """
    path = Path(path)
    events: list[dict] = []
    broken = 0

    if not path.exists():
        log.error("Файл логов не найден: %s", path)
        return events, broken

    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                broken += 1
                continue
            if isinstance(record, dict):
                events.append(record)
            else:
                broken += 1

    if broken:
        log.warning("Пропущено повреждённых строк лога: %d", broken)
    log.info("Загружено событий Suricata: %d", len(events))
    return events, broken


def extract_alerts(events: list[dict]) -> list[dict]:
    """Оставляет только события типа alert и приводит их к плоскому виду."""
    alerts: list[dict] = []
    for event in events:
        if event.get("event_type") != "alert":
            continue
        alert = event.get("alert") or {}
        signature = alert.get("signature", "")
        match = CVE_PATTERN.search(signature)
        alerts.append(
            {
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "dest_ip": event.get("dest_ip", ""),
                "signature": signature,
                "category": alert.get("category", ""),
                "severity": int(alert.get("severity", 3)),
                "cve": match.group(0).upper() if match else None,
                "proto": event.get("proto", ""),
            }
        )
    log.info("Событий типа alert: %d", len(alerts))
    return alerts


def extract_dns(events: list[dict]) -> list[dict]:
    """DNS-события: нужны для поиска аномально частых запросов от одного источника."""
    queries: list[dict] = []
    for event in events:
        if event.get("event_type") != "dns":
            continue
        dns = event.get("dns") or {}
        query = dns.get("rrname") or dns.get("query")
        if not query:
            continue
        queries.append(
            {
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "query": str(query).rstrip(".").lower(),
                "qtype": dns.get("rrtype", dns.get("type", "")),
            }
        )
    log.info("DNS-событий: %d", len(queries))
    return queries


def collect_cves(alerts: list[dict]) -> list[str]:
    """Уникальные CVE, которые встретились в сигнатурах."""
    return sorted({alert["cve"] for alert in alerts if alert.get("cve")})

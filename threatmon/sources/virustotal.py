"""Клиент VirusTotal: репутация IP-адресов, обнаруженных в логах.

Схема работы: если есть ключ и не включён офлайн-режим — идём в API и
кладываем ответ в кэш; если ключа нет или запрос не удался — берём последний
сохранённый ответ из data/cache/virustotal. Скрипт не падает, а честно
помечает, откуда взяты данные (source = api | cache | none).
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import requests

log = logging.getLogger(__name__)

API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
RETRY_STATUSES = {429, 500, 502, 503, 504}


def _normalise(attributes: dict) -> dict:
    """Оставляем только то, что реально используется в анализе."""
    stats = attributes.get("last_analysis_stats") or {}
    return {
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "reputation": attributes.get("reputation"),
        "as_owner": attributes.get("as_owner"),
        "country": attributes.get("country"),
        "last_analysis_date": attributes.get("last_analysis_date"),
    }


def parse_response(payload: dict) -> dict | None:
    """Разбирает ответ API v3: {"data": {"attributes": {...}}}.

    Вынесено отдельной функцией, чтобы формат ответа можно было проверить
    тестом на реальном примере, не обращаясь к сети.
    """
    attributes = ((payload or {}).get("data") or {}).get("attributes")
    if not attributes:
        return None
    return _normalise(attributes)


class VirusTotalClient:
    def __init__(self, api_key: str | None, cache_dir: Path, timeout: float = 10.0, offline: bool = False):
        self.api_key = api_key
        self.cache_dir = Path(cache_dir) / "virustotal"
        self.timeout = timeout
        self.offline = offline
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        # в офлайн-режиме и без ключа в сеть не ходим вообще
        self.live = bool(api_key) and not offline

    def _cache_file(self, ip: str) -> Path:
        return self.cache_dir / f"{ip}.json"

    def _read_cache(self, ip: str) -> dict | None:
        path = self._cache_file(ip)
        if not path.exists():
            return None
        try:
            with path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        except (json.JSONDecodeError, OSError) as exc:
            log.warning("Не удалось прочитать кэш VirusTotal для %s: %s", ip, exc)
            return None
        data["source"] = "cache"
        return data

    def _write_cache(self, ip: str, data: dict) -> None:
        try:
            with self._cache_file(ip).open("w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
        except OSError as exc:
            log.warning("Не удалось сохранить кэш VirusTotal для %s: %s", ip, exc)

    def _request(self, ip: str) -> dict | None:
        headers = {"x-apikey": self.api_key, "accept": "application/json"}
        for attempt in range(1, 4):
            try:
                response = requests.get(API_URL.format(ip=ip), headers=headers, timeout=self.timeout)
            except requests.Timeout:
                log.warning("VirusTotal: таймаут по %s (попытка %d)", ip, attempt)
                time.sleep(2 * attempt)
                continue
            except requests.RequestException as exc:
                log.warning("VirusTotal: сеть недоступна (%s), попытка %d", exc, attempt)
                time.sleep(2 * attempt)
                continue

            if response.status_code == 200:
                parsed = parse_response(response.json())
                if parsed is None:
                    log.warning("VirusTotal: в ответе по %s нет атрибутов", ip)
                return parsed
            if response.status_code == 404:
                # IP ещё не встречался VirusTotal — это не ошибка
                log.info("VirusTotal: отчёта по %s нет", ip)
                return None
            if response.status_code in RETRY_STATUSES:
                wait = int(response.headers.get("Retry-After", 5)) if response.status_code == 429 else 2 * attempt
                log.warning("VirusTotal: код %d по %s, пауза %d с", response.status_code, ip, wait)
                time.sleep(wait)
                continue
            log.error("VirusTotal: неожиданный код %d по %s", response.status_code, ip)
            return None
        return None

    def ip_report(self, ip: str) -> dict:
        """Отчёт по IP. Всегда возвращает словарь, поле source говорит об источнике."""
        if self.live:
            data = self._request(ip)
            total = sum(int(data.get(key) or 0) for key in ("malicious", "suspicious", "harmless", "undetected")) if data else 0
            if data is not None and total > 0:
                data["source"] = "api"
                self._write_cache(ip, data)
                return data
            log.info("VirusTotal недоступен или вернул пустой отчёт, берём сохранённый по %s", ip)
        cached = self._read_cache(ip)
        if cached is not None:
            return cached
        return {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "reputation": None,
            "as_owner": None,
            "country": None,
            "last_analysis_date": None,
            "source": "none",
        }

    def enrich(self, ips: list[str]) -> dict[str, dict]:
        reports: dict[str, dict] = {}
        for ip in ips:
            reports[ip] = self.ip_report(ip)
        used = sorted({report["source"] for report in reports.values()})
        log.info("VirusTotal: проверено %d адресов, источники: %s", len(reports), ", ".join(used) or "-")
        return reports

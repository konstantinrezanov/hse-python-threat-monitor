"""Клиент Vulners: CVSS-баллы для CVE, найденных в сигнатурах Suricata.

Это тот самый общий признак, по которому связываются два источника:
сигнатура в логе содержит CVE, а Vulners отдаёт по нему оценку опасности.
Без ключа и без сети берём сохранённые ответы из data/cache/vulners.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import requests

log = logging.getLogger(__name__)

SEARCH_URL = "https://vulners.com/api/v3/search/id/"
RETRY_STATUSES = {429, 500, 502, 503, 504}


def _extract_cvss(document: dict) -> float | None:
    """Vulners кладёт CVSS в разные места в зависимости от типа документа."""
    cvss = document.get("cvss")
    if isinstance(cvss, dict) and cvss.get("score") is not None:
        return float(cvss["score"])
    if isinstance(cvss, (int, float)):
        return float(cvss)
    for key in ("cvss3", "cvss2"):
        nested = document.get(key)
        if isinstance(nested, dict) and nested.get("cvssV3", {}).get("baseScore") is not None:
            return float(nested["cvssV3"]["baseScore"])
        if isinstance(nested, dict) and nested.get("baseScore") is not None:
            return float(nested["baseScore"])
    return None


def parse_documents(body: dict, cve: str) -> dict | None:
    """Разбирает ответ API Vulners: {"result": "OK", "data": {"documents": {...}}}."""
    if not isinstance(body, dict) or body.get("result") != "OK":
        return None
    documents = ((body.get("data") or {}).get("documents")) or {}
    document = documents.get(cve) or (next(iter(documents.values())) if documents else {})
    if not document:
        return None
    return {
        "cvss": _extract_cvss(document),
        "title": document.get("title"),
        "published": document.get("published"),
    }


class VulnersClient:
    def __init__(self, api_key: str | None, cache_dir: Path, timeout: float = 10.0, offline: bool = False):
        self.api_key = api_key
        self.cache_dir = Path(cache_dir) / "vulners"
        self.timeout = timeout
        self.offline = offline
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.live = bool(api_key) and not offline

    def _cache_file(self, cve: str) -> Path:
        return self.cache_dir / f"{cve}.json"

    def _read_cache(self, cve: str) -> dict | None:
        path = self._cache_file(cve)
        if not path.exists():
            return None
        try:
            with path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        except (json.JSONDecodeError, OSError) as exc:
            log.warning("Не удалось прочитать кэш Vulners для %s: %s", cve, exc)
            return None
        data["source"] = "cache"
        return data

    def _write_cache(self, cve: str, data: dict) -> None:
        try:
            with self._cache_file(cve).open("w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
        except OSError as exc:
            log.warning("Не удалось сохранить кэш Vulners для %s: %s", cve, exc)

    def _request(self, cve: str) -> dict | None:
        payload = {"id": cve, "fields": ["cvss", "title", "published", "description"]}
        for attempt in range(1, 4):
            try:
                response = requests.post(
                    SEARCH_URL,
                    json=payload,
                    headers={"X-Api-Key": self.api_key, "Content-Type": "application/json"},
                    timeout=self.timeout,
                )
            except requests.Timeout:
                log.warning("Vulners: таймаут по %s (попытка %d)", cve, attempt)
                time.sleep(2 * attempt)
                continue
            except requests.RequestException as exc:
                log.warning("Vulners: сеть недоступна (%s), попытка %d", exc, attempt)
                time.sleep(2 * attempt)
                continue

            if response.status_code in RETRY_STATUSES:
                log.warning("Vulners: код %d, пауза перед повтором", response.status_code)
                time.sleep(3 * attempt)
                continue
            if response.status_code != 200:
                log.error("Vulners: неожиданный код %d по %s", response.status_code, cve)
                return None

            try:
                body = response.json()
            except ValueError:
                log.error("Vulners: ответ не является JSON для %s", cve)
                return None
            if body.get("result") != "OK":
                log.warning("Vulners: запрос по %s отклонён (%s)", cve, body.get("result"))
                return None

            return parse_documents(body, cve)
        return None

    def cve_report(self, cve: str) -> dict:
        if self.live:
            data = self._request(cve)
            if data is not None:
                data["source"] = "api"
                self._write_cache(cve, data)
                return data
            log.info("Vulners недоступен, берём сохранённые данные по %s", cve)
        cached = self._read_cache(cve)
        if cached is not None:
            return cached
        return {"cvss": None, "title": None, "published": None, "source": "none"}

    def enrich(self, cves: list[str]) -> dict[str, dict]:
        reports = {cve: self.cve_report(cve) for cve in cves}
        if reports:
            used = sorted({report["source"] for report in reports.values()})
            log.info("Vulners: обработано %d CVE, источники: %s", len(reports), ", ".join(used))
        return reports

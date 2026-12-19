"""Клиент Vulners: CVSS-баллы для CVE, найденных в сигнатурах Suricata.

Это тот самый общий признак, по которому связываются два источника:
сигнатура в логе содержит CVE, а Vulners отдаёт по нему оценку опасности.
Без ключа и без сети берём сохранённые ответы из data/cache/vulners.

У Vulners на один CVE обычно два документа: CVELIST:... (запись MITRE, часто
без оценки — score 0.0, version NONE) и NVD:... (с реальным CVSS). Поэтому
клиент запрашивает оба и выбирает документ, где оценка действительно есть,
предпочитая CVSS 3.x.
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

# чем новее версия CVSS, тем выше приоритет
CVSS_VERSION_RANK = {"3.1": 4, "3.0": 3, "2.0": 2}


def _v3_score(document: dict) -> float | None:
    """Ищет оценку CVSS 3.x в полях cvss3 и metrics (там её хранит NVD)."""
    items: list[tuple[dict, bool]] = []
    cvss3 = document.get("cvss3")
    if isinstance(cvss3, dict):
        items.extend((value, True) for value in cvss3.values() if isinstance(value, dict))
    metrics = document.get("metrics")
    if isinstance(metrics, dict):
        for block in metrics.values():
            if isinstance(block, dict):
                items.extend((value, False) for value in block.values() if isinstance(value, dict))

    best: float | None = None
    for item, from_cvss3 in items:
        score = item.get("baseScore")
        version = str(item.get("version") or "")
        if score is None:
            continue
        # оценка 3.x: либо версия указана явно, либо запись лежит в блоке cvss3 без версии
        if not (version.startswith("3") or (from_cvss3 and not version)):
            continue
        if best is None or float(score) > best:
            best = float(score)
    return best


def _extract_cvss(document: dict) -> float | None:
    """Оценка CVSS: сначала 3.x, затем поле cvss; нулевая оценка = данных нет."""
    score = _v3_score(document)
    if score is not None:
        return score

    cvss = document.get("cvss")
    if isinstance(cvss, dict):
        raw = cvss.get("score")
        if raw is not None and float(raw) > 0:
            return float(raw)
    elif isinstance(cvss, (int, float)) and cvss > 0:
        return float(cvss)
    return None


def _document_rank(document: dict) -> tuple[int, int, int]:
    """Чем больше кортеж, тем полезнее документ."""
    cvss = document.get("cvss") if isinstance(document.get("cvss"), dict) else {}
    version = str(cvss.get("version") or "")
    has_score = 1 if _extract_cvss(document) is not None else 0
    return (has_score, CVSS_VERSION_RANK.get(version, 0), len(str(document.get("title") or "")))


def parse_documents(body: dict, cve: str) -> dict | None:
    """Разбирает ответ API Vulners: {"result": "OK", "data": {"documents": {...}}}."""
    if not isinstance(body, dict) or body.get("result") != "OK":
        return None
    documents = ((body.get("data") or {}).get("documents")) or {}
    candidates = [document for document in documents.values() if isinstance(document, dict)]
    if not candidates:
        return None
    document = max(candidates, key=_document_rank)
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
        # у Vulners несколько документов на один CVE, запрашиваем все варианты идентификатора
        payload = {
            "id": [cve, f"NVD:{cve}", f"CVELIST:{cve}"],
            "fields": ["cvss", "cvss3", "metrics", "title", "published", "description"],
        }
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
            if data is not None and data.get("cvss") is not None:
                data["source"] = "api"
                self._write_cache(cve, data)
                return data
            if data is not None:
                log.info("Vulners не дал оценки по %s, берём сохранённые данные", cve)
            else:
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

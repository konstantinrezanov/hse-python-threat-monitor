"""Анализ собранных событий: агрегация, корреляция источников и оценка риска.

Идея: каждое событие лога относится к какому-то источнику (src_ip). По IP
собираются все сигнатуры, CVE и DNS-запросы, затем IP обогащается отчётом
VirusTotal, а CVE — оценкой CVSS из Vulners. Из этих трёх факторов получается
итоговый риск, по которому дальше выбирается реакция.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict

import pandas as pd

# веса факторов в итоговой оценке, сумма = 1
RISK_WEIGHTS = {"cvss": 0.40, "vt": 0.30, "freq": 0.30}

# сколько событий от одного адреса считается «очень много» (дальше фактор не растёт)
FREQUENCY_SATURATION = 10

# пороги уровней: (нижняя граница балла, название)
RISK_LEVELS = ((8.0, "критический"), (6.0, "высокий"), (3.0, "средний"), (0.0, "низкий"))

THREAT_COLUMNS = [
    "src_ip",
    "events",
    "alerts",
    "dns_queries",
    "dns_max_burst",
    "max_severity",
    "cves",
    "signatures",
    "vt_malicious",
    "vt_total",
    "vt_score",
    "max_cvss",
    "cvss_factor",
    "risk_score",
    "risk_level",
    "sources",
]


def risk_level(score: float) -> str:
    """Переводит балл в словесный уровень риска."""
    for border, name in RISK_LEVELS:
        if score >= border:
            return name
    return "низкий"


def frequency_factor(events: int) -> float:
    """0..10: чем чаще адрес мелькает в логах, тем выше вклад фактора частоты."""
    if events <= 0:
        return 0.0
    return round(min(1.0, events / FREQUENCY_SATURATION) * 10, 2)


def vt_factor(report: dict) -> tuple[float, int, int]:
    """0..10: доля антивирусов, отметивших адрес как вредоносный."""
    malicious = int(report.get("malicious") or 0)
    total = sum(int(report.get(key) or 0) for key in ("malicious", "suspicious", "harmless", "undetected"))
    if total <= 0:
        return 0.0, malicious, 0
    return round(malicious / total * 10, 2), malicious, total


def cvss_factor(cvss: float | None) -> float:
    """CVSS уже в шкале 0..10, но берём максимум по найденным CVE."""
    return round(float(cvss), 2) if cvss else 0.0


def risk_score(cvss_part: float, vt_part: float, freq_part: float) -> float:
    score = (
        RISK_WEIGHTS["cvss"] * cvss_part
        + RISK_WEIGHTS["vt"] * vt_part
        + RISK_WEIGHTS["freq"] * freq_part
    )
    return round(score, 2)


def is_public_ip(ip: str) -> bool:
    """Для внутренних адресов нет смысла спрашивать VirusTotal."""
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback or address.is_multicast)


def dns_bursts(dns_records: list[dict], threshold: int) -> pd.DataFrame:
    """Пары (источник, домен), которые встречаются чаще порога."""
    if not dns_records:
        return pd.DataFrame(columns=["src_ip", "query", "count"])
    frame = pd.DataFrame(dns_records)
    grouped = frame.groupby(["src_ip", "query"]).size().reset_index(name="count")
    return grouped[grouped["count"] >= threshold].sort_values("count", ascending=False).reset_index(drop=True)


def build_threats(
    alerts: list[dict],
    dns_records: list[dict],
    vt_reports: dict[str, dict],
    cve_reports: dict[str, dict],
    dns_threshold: int = 20,
    cvss_threshold: float = 7.0,
) -> pd.DataFrame:
    """Собирает по каждому источнику событий строку с признаками и оценкой риска."""
    buckets: dict[str, dict] = defaultdict(
        lambda: {
            "events": 0,
            "alerts": 0,
            "dns_queries": 0,
            "severities": [],
            "signatures": set(),
            "cves": set(),
            "bursts": defaultdict(int),
        }
    )

    for alert in alerts:
        ip = alert.get("src_ip")
        if not ip:
            continue
        bucket = buckets[ip]
        bucket["events"] += 1
        bucket["alerts"] += 1
        bucket["severities"].append(int(alert.get("severity", 3)))
        if alert.get("signature"):
            bucket["signatures"].add(alert["signature"])
        if alert.get("cve"):
            bucket["cves"].add(alert["cve"])

    for record in dns_records:
        ip = record.get("src_ip")
        if not ip:
            continue
        bucket = buckets[ip]
        bucket["events"] += 1
        bucket["dns_queries"] += 1
        bucket["bursts"][record["query"]] += 1

    rows: list[dict] = []
    for ip, bucket in buckets.items():
        # данные из VirusTotal есть только для публичных адресов
        report = vt_reports.get(ip) if is_public_ip(ip) else None
        vt_part, vt_malicious, vt_total = vt_factor(report or {})
        vt_source = (report or {}).get("source", "none")

        cve_cvss = [(cve, (cve_reports.get(cve) or {}).get("cvss")) for cve in sorted(bucket["cves"])]
        scores = [float(score) for _, score in cve_cvss if score]
        max_cvss = max(scores, default=0.0)
        # в расчёт риска идёт только то, что опаснее порога из настроек
        relevant_cvss = max([score for score in scores if score >= cvss_threshold], default=0.0)
        # откуда именно пришли оценки CVSS: из API или из сохранённых ответов
        cve_sources = {(cve_reports.get(cve) or {}).get("source") for cve in bucket["cves"]} - {None}
        cvss_source = "api" if "api" in cve_sources else ("cache" if "cache" in cve_sources else "none")

        events = bucket["events"]
        freq_part = frequency_factor(events)
        score = risk_score(cvss_factor(relevant_cvss), vt_part, freq_part)
        max_burst = max(bucket["bursts"].values(), default=0)

        sources = ["suricata"]
        if vt_source != "none" and is_public_ip(ip):
            sources.append(f"virustotal:{vt_source}")
        if cvss_source != "none":
            sources.append(f"vulners:{cvss_source}")

        rows.append(
            {
                "src_ip": ip,
                "events": events,
                "alerts": bucket["alerts"],
                "dns_queries": bucket["dns_queries"],
                "dns_max_burst": max_burst,
                "max_severity": min(bucket["severities"]) if bucket["severities"] else 0,
                "cves": ", ".join(sorted(bucket["cves"])),
                "signatures": "; ".join(sorted(bucket["signatures"])[:3]),
                "vt_malicious": vt_malicious,
                "vt_total": vt_total,
                "vt_score": vt_part,
                "max_cvss": cvss_factor(max_cvss),
                "cvss_factor": cvss_factor(relevant_cvss),
                "risk_score": score,
                "risk_level": risk_level(score),
                "sources": ", ".join(sources),
            }
        )

    if not rows:
        return pd.DataFrame(columns=THREAT_COLUMNS)

    frame = pd.DataFrame(rows, columns=THREAT_COLUMNS)
    return frame.sort_values(["risk_score", "events"], ascending=False).reset_index(drop=True)


def level_distribution(threats: pd.DataFrame) -> dict[str, int]:
    """Сколько угроз попало в каждый уровень риска (в фиксированном порядке)."""
    order = [name for _, name in RISK_LEVELS]
    counts = threats["risk_level"].value_counts().to_dict() if not threats.empty else {}
    return {name: int(counts.get(name, 0)) for name in order}


def top_by_events(threats: pd.DataFrame, limit: int = 5) -> pd.DataFrame:
    if threats.empty:
        return threats
    return threats.sort_values("events", ascending=False).head(limit).reset_index(drop=True)


def top_by_risk(threats: pd.DataFrame, limit: int = 5) -> pd.DataFrame:
    if threats.empty:
        return threats
    return threats.sort_values("risk_score", ascending=False).head(limit).reset_index(drop=True)


def summary(threats: pd.DataFrame, alerts: list[dict], dns_records: list[dict]) -> dict:
    """Короткая сводка для отчёта и вывода в консоль."""
    return {
        "events_total": int(len(alerts) + len(dns_records)),
        "alerts_total": int(len(alerts)),
        "dns_total": int(len(dns_records)),
        "unique_ips": int(threats["src_ip"].nunique()) if not threats.empty else 0,
        "threats_total": int(len(threats)),
        "levels": level_distribution(threats),
        "max_risk_score": float(threats["risk_score"].max()) if not threats.empty else 0.0,
    }

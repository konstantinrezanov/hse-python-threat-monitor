#!/usr/bin/env python3
"""Точка входа: полный цикл мониторинга (сбор -> анализ -> реагирование -> отчёт)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from threatmon import analysis, report, response
from threatmon.config import load_settings
from threatmon.logging_setup import configure_logging
from threatmon.sources import suricata
from threatmon.sources.virustotal import VirusTotalClient
from threatmon.sources.vulners import VulnersClient


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Мониторинг и реагирование на угрозы по логам Suricata с обогащением из VirusTotal и Vulners",
    )
    parser.add_argument("--logs", help="путь к файлу логов Suricata (eve.json)")
    parser.add_argument("--out", help="каталог для отчёта, графиков и журнала")
    parser.add_argument("--cvss-threshold", type=float, help="порог CVSS: CVE ниже него не влияет на риск")
    parser.add_argument("--dns-threshold", type=int, help="сколько запросов к одному домену считать аномалией")
    parser.add_argument("--report-format", choices=["json", "csv", "both"], help="формат отчёта")
    parser.add_argument("--min-risk", type=float, help="не показывать угрозы с риском ниже указанного")
    parser.add_argument("--offline", action="store_true", help="не обращаться к API, использовать сохранённые ответы")
    parser.add_argument("--verbose", "-v", action="store_true", help="подробный вывод в консоль")
    return parser.parse_args(argv)


def print_summary(threats, stats: dict) -> None:
    print("\n=== Итоги анализа ===")
    print(f"Событий обработано: {stats['events_total']} (алертов {stats['alerts_total']}, DNS {stats['dns_total']})")
    print(f"Уникальных источников: {stats['unique_ips']}")
    levels = ", ".join(f"{name}: {count}" for name, count in stats["levels"].items())
    print(f"Уровни риска — {levels}")
    if threats is None or len(threats) == 0:
        print("Подозрительных источников не найдено")
        return
    top = threats.head(5)
    print("\nТоп угроз:")
    for _, row in top.iterrows():
        print(
            f"  {row['src_ip']:<16} риск {row['risk_score']:<5} ({row['risk_level']}) "
            f"событий {row['events']:<3} CVSS {row['max_cvss']:<4} VT {row['vt_malicious']}"
        )


def run(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    settings = load_settings(
        {
            "logs": args.logs,
            "out": args.out,
            "cvss_threshold": args.cvss_threshold,
            "dns_threshold": args.dns_threshold,
            "report_format": args.report_format,
            "offline": True if args.offline else None,
        }
    )

    log = configure_logging(settings.out_dir, verbose=args.verbose)
    log.info("Старт мониторинга, режим %s", "офлайн" if settings.offline else "онлайн")
    if not settings.virustotal_key:
        log.info("Ключ VirusTotal не задан — используются сохранённые отчёты из кэша")
    if not settings.vulners_key:
        log.info("Ключ Vulners не задан — используются сохранённые оценки CVSS из кэша")

    events, broken = suricata.load_events(settings.logs_path)
    if broken:
        log.warning("Повреждённых строк в логе: %d", broken)
    alerts = suricata.extract_alerts(events)
    dns_records = suricata.extract_dns(events)
    cves = suricata.collect_cves(alerts)

    public_ips = sorted({alert["src_ip"] for alert in alerts if alert.get("src_ip") and analysis.is_public_ip(alert["src_ip"])})
    vt_client = VirusTotalClient(settings.virustotal_key, settings.cache_dir, settings.request_timeout, settings.offline)
    vulners_client = VulnersClient(settings.vulners_key, settings.cache_dir, settings.request_timeout, settings.offline)

    try:
        vt_reports = vt_client.enrich(public_ips)
    except Exception as exc:  # источник не должен ронять весь прогон
        log.error("VirusTotal недоступен целиком: %s", exc)
        vt_reports = {}
    try:
        cve_reports = vulners_client.enrich(cves)
    except Exception as exc:
        log.error("Vulners недоступен целиком: %s", exc)
        cve_reports = {}

    threats = analysis.build_threats(
        alerts,
        dns_records,
        vt_reports,
        cve_reports,
        dns_threshold=settings.dns_threshold,
        cvss_threshold=settings.cvss_threshold,
    )

    if args.min_risk is not None and not threats.empty:
        threats = threats[threats["risk_score"] >= args.min_risk].reset_index(drop=True)

    stats = analysis.summary(threats, alerts, dns_records)
    print_summary(threats, stats)

    notifier = response.Notifier(settings.out_dir)
    responder = response.Responder(settings.out_dir, notifier)
    responder.handle_all(threats)

    # в отчёт пишем путь относительно корня проекта, чтобы он не зависел от машины
    try:
        logs_display = str(settings.logs_path.relative_to(Path(__file__).resolve().parent))
    except ValueError:
        logs_display = str(settings.logs_path)

    meta = {
        "plots": [],
        "report_files": [],
        "sources": {
            "suricata": logs_display,
            "virustotal": "api" if vt_client.live else "cache",
            "vulners": "api" if vulners_client.live else "cache",
        },
        "settings": {
            "cvss_threshold": settings.cvss_threshold,
            "dns_threshold": settings.dns_threshold,
            "offline": settings.offline,
        },
        "formula": "risk = 0.40*CVSS + 0.30*VT + 0.30*FREQ",
    }

    payload = report.build_report(stats, threats, meta)
    payload["meta"]["actions"] = responder.actions

    paths: list[Path] = []
    if settings.report_format in {"json", "both"}:
        paths.append(report.save_json(payload, settings.out_dir / "report.json"))
    if settings.report_format in {"csv", "both"}:
        paths.append(report.save_csv(threats, settings.out_dir / "report.csv"))

    payload["meta"]["report_files"] = [str(path) for path in paths]
    plots = [
        report.plot_top_ips(threats, settings.out_dir / "top_ips.png"),
        report.plot_risk_levels(analysis.level_distribution(threats), settings.out_dir / "risk_levels.png"),
    ]
    payload["meta"]["plots"] = [str(path) for path in plots]

    # перезаписываем JSON уже с путями к файлам, чтобы отчёт был самодостаточным
    if settings.report_format in {"json", "both"}:
        report.save_json(payload, settings.out_dir / "report.json")

    log.info("Готово: %d файлов отчёта, %d графиков", len(paths), len(plots))
    print(f"\nОтчёт: {', '.join(str(path) for path in paths)}")
    print(f"Графики: {', '.join(str(path) for path in plots)}")
    return 0


if __name__ == "__main__":
    sys.exit(run())

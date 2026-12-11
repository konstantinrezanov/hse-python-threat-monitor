"""Формирование отчёта: JSON/CSV и два графика PNG."""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # графики строятся без окна, это важно для запуска на сервере
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

log = logging.getLogger(__name__)

LEVEL_COLORS = {
    "критический": "#8b1a1a",
    "высокий": "#c1440e",
    "средний": "#c98a1b",
    "низкий": "#3b7a57",
}


def _timestamp() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def save_json(payload: dict, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    log.info("Отчёт сохранён: %s", path)
    return path


def save_csv(threats, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = threats.to_dict("records") if hasattr(threats, "to_dict") else list(threats)
    fieldnames = list(rows[0].keys()) if rows else ["src_ip", "risk_score", "risk_level"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    log.info("Таблица сохранена: %s", path)
    return path


def plot_top_ips(threats, path: Path, limit: int = 10) -> Path:
    """Столбчатая диаграмма: самые активные адреса по числу событий."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    figure, axis = plt.subplots(figsize=(9, 4.8))
    if threats is None or len(threats) == 0:
        axis.text(0.5, 0.5, "Нет данных для построения графика", ha="center", va="center")
        axis.axis("off")
    else:
        top = threats.sort_values("events", ascending=False).head(limit).iloc[::-1]
        colors = [LEVEL_COLORS.get(level, "#4a5568") for level in top["risk_level"]]
        axis.barh(top["src_ip"], top["events"], color=colors)
        for position, (events, score) in enumerate(zip(top["events"], top["risk_score"])):
            axis.text(events + max(top["events"]) * 0.01, position, f"риск {score}", va="center", fontsize=8)
        axis.set_xlabel("Количество событий")
        axis.set_title(f"Топ-{min(limit, len(top))} источников по числу событий")
        axis.grid(axis="x", alpha=0.25)
        handles = [Patch(color=color, label=name) for name, color in LEVEL_COLORS.items()]
        axis.legend(handles=handles, title="Уровень риска", loc="lower right", fontsize=8, title_fontsize=8)
        figure.tight_layout()

    figure.savefig(path, dpi=160)
    plt.close(figure)
    log.info("График сохранён: %s", path)
    return path


def plot_risk_levels(distribution: dict[str, int], path: Path) -> Path:
    """Столбцы по уровням риска — видно, насколько «шумный» день был."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    figure, axis = plt.subplots(figsize=(7, 4.2))
    names = list(distribution.keys())
    values = [distribution[name] for name in names]
    axis.bar(names, values, color=[LEVEL_COLORS.get(name, "#4a5568") for name in names])
    for position, value in enumerate(values):
        axis.text(position, value + max(values + [1]) * 0.02, str(value), ha="center", fontsize=9)
    axis.set_ylabel("Количество угроз")
    axis.set_title("Распределение угроз по уровням риска")
    axis.grid(axis="y", alpha=0.25)
    figure.tight_layout()
    figure.savefig(path, dpi=160)
    plt.close(figure)
    log.info("График сохранён: %s", path)
    return path


def build_report(summary: dict, threats, meta: dict) -> dict:
    """Собирает словарь отчёта, который потом уходит в JSON."""
    records = threats.to_dict("records") if hasattr(threats, "to_dict") else list(threats)
    return {
        "generated_at": _timestamp(),
        "meta": meta,
        "summary": summary,
        "threats": records,
    }

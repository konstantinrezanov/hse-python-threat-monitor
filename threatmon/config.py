"""Настройки проекта: .env -> config.json -> аргументы командной строки.

Ключи API и пороги не должны жить в коде, поэтому всё собирается в один
объект Settings и дальше передаётся по функциям явно.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

try:  # python-dotenv нужен только для .env, без него читаем обычные переменные окружения
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover

    def load_dotenv(*args, **kwargs):
        return False


BASE_DIR = Path(__file__).resolve().parent.parent


def _as_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def _as_path(value, default: Path) -> Path:
    path = Path(str(value)).expanduser()
    return path if path.is_absolute() else (BASE_DIR / path)


@dataclass
class Settings:
    logs_path: Path
    out_dir: Path
    cache_dir: Path
    virustotal_key: str | None
    vulners_key: str | None
    cvss_threshold: float
    dns_threshold: int
    request_timeout: float
    report_format: str
    offline: bool


def load_settings(overrides: dict | None = None) -> Settings:
    """Собирает настройки из трёх источников, приоритет: CLI > env > config.json."""
    overrides = overrides or {}
    load_dotenv(BASE_DIR / ".env")

    file_conf: dict = {}
    conf_path = BASE_DIR / "config.json"
    if conf_path.exists():
        with conf_path.open(encoding="utf-8") as fh:
            file_conf = json.load(fh)

    def pick(key: str, env_name: str, default):
        # сначала аргумент CLI, потом переменная окружения, потом config.json, потом значение по умолчанию
        if key in overrides and overrides[key] is not None:
            return overrides[key]
        env_value = os.getenv(env_name)
        if env_value not in (None, ""):
            return env_value
        if key in file_conf and file_conf[key] not in (None, ""):
            return file_conf[key]
        return default

    return Settings(
        logs_path=_as_path(pick("logs", "LOGS_PATH", "data/suricata/eve.json"), BASE_DIR / "data/suricata/eve.json"),
        out_dir=_as_path(pick("out", "OUT_DIR", "out"), BASE_DIR / "out"),
        cache_dir=_as_path(pick("cache_dir", "CACHE_DIR", "data/cache"), BASE_DIR / "data/cache"),
        virustotal_key=os.getenv("VIRUSTOTAL_API_KEY") or file_conf.get("virustotal_key"),
        vulners_key=os.getenv("VULNERS_API_KEY") or file_conf.get("vulners_key"),
        cvss_threshold=float(pick("cvss_threshold", "CVSS_THRESHOLD", 7.0)),
        dns_threshold=int(pick("dns_threshold", "DNS_THRESHOLD", 20)),
        request_timeout=float(pick("timeout", "REQUEST_TIMEOUT", 10)),
        report_format=str(pick("report_format", "REPORT_FORMAT", "both")).lower(),
        offline=_as_bool(pick("offline", "OFFLINE", False)),
    )

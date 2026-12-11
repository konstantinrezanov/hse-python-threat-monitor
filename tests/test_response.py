"""Тесты реагирования: действие зависит от уровня риска."""

import json

from threatmon.response import Notifier, Responder


def make_threat(level: str, score: float = 9.0) -> dict:
    return {
        "src_ip": "45.155.205.233",
        "risk_level": level,
        "risk_score": score,
        "events": 18,
        "max_cvss": 10.0,
        "vt_malicious": 47,
    }


def test_critical_blocks_ip_and_notifies(tmp_path):
    responder = Responder(tmp_path, Notifier(tmp_path, dry_run=True))

    record = responder.handle(make_threat("критический", 8.96))

    assert "block" in record["actions"]
    assert "simulated" in record["actions"]
    blocked = json.loads((tmp_path / "blocked_ips.json").read_text(encoding="utf-8"))
    assert "45.155.205.233" in blocked
    assert "критический" in blocked["45.155.205.233"]["reason"]
    assert "Угроза уровня «критический»" in (tmp_path / "notifications.log").read_text(encoding="utf-8")


def test_high_level_notifies_without_blocking(tmp_path):
    responder = Responder(tmp_path, Notifier(tmp_path, dry_run=True))

    record = responder.handle(make_threat("высокий", 6.2))

    assert record["actions"] == ["simulated"]
    assert not (tmp_path / "blocked_ips.json").exists()


def test_low_level_only_logs(tmp_path):
    responder = Responder(tmp_path, Notifier(tmp_path, dry_run=True))

    record = responder.handle(make_threat("низкий", 1.5))

    assert record["actions"] == ["log"]
    assert not (tmp_path / "blocked_ips.json").exists()
    assert not (tmp_path / "notifications.log").exists()


def test_notifier_falls_back_to_simulation_without_token(tmp_path):
    notifier = Notifier(tmp_path, telegram_token=None, telegram_chat_id=None)

    mode = notifier.send("тестовое уведомление")

    assert notifier.dry_run is True
    assert mode == "simulated"

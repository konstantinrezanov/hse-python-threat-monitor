"""Реагирование на угрозы по уровню риска.

Реальная блокировка не выполняется — по условию задания достаточно имитации.
Для критического уровня адрес попадает в out/blocked_ips.json, плюс уходит
уведомление; для высокого — только уведомление; для среднего — запись в журнал
событий; для низкого — строка в лог со уровнем DEBUG.

Уведомления по умолчанию работают в режиме имитации: текст печатается в
консоль и складывается в out/notifications.log. Реальная отправка в Telegram
включается переменными TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import requests

log = logging.getLogger(__name__)

ACTIONS_BY_LEVEL = {
    "критический": ("block", "notify"),
    "высокий": ("notify",),
    "средний": ("log",),
    "низкий": ("log",),
}


class Notifier:
    """Отправка уведомлений о найденных угрозах."""

    def __init__(
        self,
        out_dir: Path,
        telegram_token: str | None = None,
        telegram_chat_id: str | None = None,
        dry_run: bool = True,
        timeout: float = 10.0,
    ):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.telegram_token = telegram_token
        self.telegram_chat_id = telegram_chat_id
        self.timeout = timeout
        # живая отправка возможна только если есть и токен, и чат
        self.dry_run = dry_run or not (telegram_token and telegram_chat_id)
        self.log_path = self.out_dir / "notifications.log"

    def _write_local(self, message: str) -> None:
        stamp = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {message}\n")

    def _send_telegram(self, message: str) -> bool:
        url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
        try:
            response = requests.post(
                url,
                json={"chat_id": self.telegram_chat_id, "text": message},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            log.warning("Не удалось отправить уведомление в Telegram: %s", exc)
            return False
        if response.status_code == 429:
            log.warning("Telegram: превышен лимит отправки, уведомление пропущено")
            return False
        if response.status_code != 200:
            log.warning("Telegram ответил кодом %d", response.status_code)
            return False
        return True

    def send(self, message: str) -> str:
        """Возвращает режим отправки: telegram или имитация."""
        self._write_local(message)
        if self.dry_run:
            print(f"[УВЕДОМЛЕНИЕ] {message}")
            return "simulated"
        if self._send_telegram(message):
            return "telegram"
        print(f"[УВЕДОМЛЕНИЕ] {message}")
        return "simulated"


class Responder:
    """Выполняет действие, соответствующее уровню риска."""

    def __init__(self, out_dir: Path, notifier: Notifier):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.notifier = notifier
        self.blocked_file = self.out_dir / "blocked_ips.json"
        self.blocked: dict[str, dict] = self._load_blocked()
        self.actions: list[dict] = []

    def _load_blocked(self) -> dict[str, dict]:
        if not self.blocked_file.exists():
            return {}
        try:
            with self.blocked_file.open(encoding="utf-8") as fh:
                return json.load(fh)
        except (json.JSONDecodeError, OSError):
            log.warning("Файл заблокированных адресов повреждён, начинаем заново")
            return {}

    def _save_blocked(self) -> None:
        with self.blocked_file.open("w", encoding="utf-8") as fh:
            json.dump(self.blocked, fh, ensure_ascii=False, indent=2)

    def simulate_block(self, ip: str, reason: str) -> None:
        """Имитация блокировки: адрес попадает в журнал заблокированных."""
        self.blocked[ip] = {
            "reason": reason,
            "blocked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        }
        self._save_blocked()
        log.warning("ИМИТАЦИЯ БЛОКИРОВКИ: %s (%s)", ip, reason)
        print(f"[БЛОКИРОВКА] {ip} — {reason}")

    def notify(self, threat: dict) -> str:
        message = (
            f"Угроза уровня «{threat['risk_level']}»: {threat['src_ip']} "
            f"(риск {threat['risk_score']}, событий {threat['events']}, "
            f"CVSS {threat['max_cvss']}, детекций VT {threat['vt_malicious']})"
        )
        return self.notifier.send(message)

    def handle(self, threat: dict) -> dict:
        level = threat["risk_level"]
        actions = ACTIONS_BY_LEVEL.get(level, ("log",))
        done: list[str] = []

        if "block" in actions:
            self.simulate_block(threat["src_ip"], f"{level} риск {threat['risk_score']}")
            done.append("block")
        if "notify" in actions:
            done.append(self.notify(threat))
        if "log" in actions and level == "средний":
            log.warning("Средний риск: %s (риск %s) записан в журнал", threat["src_ip"], threat["risk_score"])
            done.append("log")
        if "log" in actions and level == "низкий":
            log.debug("Низкий риск: %s (риск %s)", threat["src_ip"], threat["risk_score"])
            done.append("log")

        record = {"src_ip": threat["src_ip"], "risk_level": level, "risk_score": threat["risk_score"], "actions": done}
        self.actions.append(record)
        return record

    def handle_all(self, threats) -> list[dict]:
        for threat in threats.to_dict("records") if hasattr(threats, "to_dict") else threats:
            self.handle(threat)
        blocked = sum(1 for action in self.actions if "block" in action["actions"])
        notified = sum(1 for action in self.actions if "notify" in action["actions"] or "simulated" in action["actions"])
        log.info("Реагирование выполнено: объектов %d, блокировок %d, уведомлений %d", len(self.actions), blocked, notified)
        return self.actions

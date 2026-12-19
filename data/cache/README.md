# Кэш ответов API

Здесь лежат сохранённые ответы VirusTotal и Vulners, чтобы скрипт запускался
без сети и без ключей. Формат файлов — тот же набор полей, который отдаёт
соответствующий API (уже нормализованный клиентом в `threatmon/sources/`).

## Что в данных настоящего

| Поле | Происхождение |
|---|---|
| `cvss`, `published` в `vulners/*.json` | настоящие ответы Vulners API v3 (документ `NVD:...`), получены живым запросом 19.12.2026 по всем шести CVE; значения CVSS совпадают с MITRE CVE Services |
| `malicious`, `suspicious`, `harmless`, `undetected`, `reputation`, `as_owner`, `country`, `last_analysis_date` в `virustotal/*.json` | настоящие ответы VirusTotal API v3, получены живым запросом 19.12.2026 по всем семи публичным адресам из `data/suricata/eve.json` |

Владельцы сетей и страны в VirusTotal и в RDAP могут не совпадать: это разные
источники (RDAP — регистратор сети, VirusTotal — своя привязка ASN/геолокации).
В кэше лежат значения VirusTotal, потому что именно этот источник указан в
задании.

## Как обновить кэш

1. Получить ключи: VirusTotal — https://www.virustotal.com/gui/my-apikey,
   Vulners — https://vulners.com/userinfo (скоуп `api`).
2. Записать их в `.env` (`VIRUSTOTAL_API_KEY`, `VULNERS_API_KEY`).
3. Запустить `python main.py` — клиенты сходят в API и перезапишут файлы здесь
   реальными ответами. Повторный запуск без сети и без ключей продолжит
   работать на обновлённом кэше.

Скрипт не доверяет кэшу слепо: в отчёте по каждому адресу в поле `sources`
видно, откуда взяты данные (`virustotal:api` или `virustotal:cache`).

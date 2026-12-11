from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from .config import BASE_DIR

DEFAULT_HOST = os.getenv("QAX_SYSLOG_HOST", "0.0.0.0")
DEFAULT_PORT = int(os.getenv("QAX_SYSLOG_PORT", "8083"))
RETENTION_DAYS = max(1, int(os.getenv("QAX_RETENTION_DAYS", "7")))
LOG_PATH = Path(os.getenv("QAX_ALARM_LOG") or (BASE_DIR / "qaxalarm.log"))
MAX_ALERTS = max(50, int(os.getenv("QAX_MAX_ALERTS", "2000")))
DEDUPE_SECONDS = max(0, int(os.getenv("QAX_DEDUPE_SECONDS", "600")))
MAX_RAW_CHARS = 8192

SEVERITY_NAMES = {
    5: "严重",
    4: "高危",
    3: "中危",
    2: "低危",
    1: "提示",
    0: "未分类",
}

SEVERITY_PATTERNS = (
    (5, re.compile(r"严重|紧急|危急|灾难|critical|fatal|emergency", re.IGNORECASE)),
    (4, re.compile(r"高危|高风险|\bhigh\b", re.IGNORECASE)),
    (3, re.compile(r"中危|中风险|\bmedium\b|\bwarning\b|\bwarn\b", re.IGNORECASE)),
    (2, re.compile(r"低危|低风险|\blow\b", re.IGNORECASE)),
    (1, re.compile(r"提示|信息|\binfo\b|\bnotice\b|informational", re.IGNORECASE)),
)

ALERT_HINT_RE = re.compile(
    r"告警|警情|攻击|威胁|入侵|病毒|木马|恶意|风险|漏洞|暴力|扫描|钓鱼|异常登录|登录失败|C2|"
    r"alert|threat|attack|intrusion|malware|risk|exploit|scan",
    re.IGNORECASE,
)
STATUS_WORDS = {
    "已拦截",
    "已阻断",
    "已记录",
    "已观察",
    "已处置",
    "已封禁",
    "已忽略",
    "成功",
    "失败",
    "允许",
    "拒绝",
    "阻断",
    "拦截",
    "记录",
    "观察",
    "告警",
    "系统日志",
    "未知",
    "是",
    "否",
}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DATETIME_RE = re.compile(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}[ T]\d{1,2}:\d{2}:\d{2}")
SYSLOG_TS_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+")
PRI_RE = re.compile(r"^<\d{1,3}>")

ID_KEYS = ("id", "alertid", "eventid", "uuid", "事件id", "告警id")
SEVERITY_KEYS = (
    "severity",
    "level",
    "risklevel",
    "alertlevel",
    "threatlevel",
    "grade",
    "级别",
    "危险等级",
    "告警级别",
    "风险等级",
)
NAME_KEYS = (
    "name",
    "alertname",
    "rulename",
    "threatname",
    "title",
    "eventname",
    "attacktype",
    "category",
    "告警名称",
    "规则名称",
    "事件名称",
    "攻击类型",
    "威胁名称",
)
TIME_KEYS = (
    "time",
    "timestamp",
    "alerttime",
    "happentime",
    "occurtime",
    "eventtime",
    "starttime",
    "时间",
    "告警时间",
    "发生时间",
)
SRC_KEYS = ("srcip", "sourceip", "sip", "attackerip", "attackip", "源ip", "攻击ip")
DST_KEYS = ("dstip", "destinationip", "dip", "victimip", "targetip", "目的ip", "受害ip")

_LOCK = threading.RLock()
_ALERTS: deque[dict[str, Any]] = deque(maxlen=MAX_ALERTS)
_STATS: dict[str, dict[int, int]] = {}
_SEEN: dict[str, float] = {}
_LOADED = False
_SERVER: "QaxSyslogServer | None" = None
_LAST_PRUNE = 0.0


def _normalize_key(value: Any) -> str:
    return re.sub(r"[\s_\-:：]+", "", str(value or "")).lower()


_NORMALIZED_STATUS = {_normalize_key(word) for word in STATUS_WORDS}


def _sanitize_raw(raw: str) -> str:
    text = str(raw or "").replace("\x00", " ").replace("\r", " ").replace("\n", " ").strip()
    return text[:MAX_RAW_CHARS]


def _valid_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _flatten_json(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            rows.extend(_flatten_json(child, f"{prefix}.{key}" if prefix else str(key)))
    elif isinstance(value, list):
        for child in value:
            rows.extend(_flatten_json(child, prefix))
    elif value is not None:
        rows.append((prefix, str(value)))
    return rows


def _field_by_keys(fields: list[tuple[str, str]], keys: tuple[str, ...]) -> str:
    wanted = {_normalize_key(key) for key in keys}
    for key, value in fields:
        leaf = _normalize_key(str(key).split(".")[-1])
        if leaf in wanted:
            text = str(value or "").strip()
            if text:
                return text
    return ""


def _pick_severity(text: str) -> int:
    for level, pattern in SEVERITY_PATTERNS:
        if pattern.search(text):
            return level
    return 0


def _clean_name(value: str) -> str:
    text = str(value or "").strip()
    text = re.sub(r"^[\[\]()（）【】\s]+", "", text)
    text = re.sub(
        r"^(严重|紧急|危急|灾难|高危|高风险|中危|中风险|低危|低风险|提示|信息|"
        r"critical|fatal|emergency|high|medium|warning|warn|low|info|notice)"
        r"[\s:：|,，\-]+",
        "",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\s+", " ", text).strip(" |,，;；:：")
    if _normalize_key(text) in _NORMALIZED_STATUS:
        return ""
    if _normalize_key(text) in {_normalize_key(name) for name in SEVERITY_NAMES.values()}:
        return ""
    return text[:120]


def _guess_name(fields: list[tuple[str, str]]) -> str:
    best = ""
    best_score = -1
    for _, value in fields:
        text = str(value or "").strip()
        if not text or len(text) > 120:
            continue
        normalized = _normalize_key(text)
        if normalized in {"skeye", "qax", "qianxin", "syslog"} or normalized in _NORMALIZED_STATUS:
            continue
        if IP_RE.fullmatch(text) or re.fullmatch(r"[\d.:+\-/ ]+", text):
            continue
        if DATETIME_RE.fullmatch(text):
            continue
        cjk = len(re.findall(r"[\u4e00-\u9fff]", text))
        score = cjk * 2
        if re.search(r"[A-Za-z0-9]", text):
            score += 3
        if 2 <= len(text) <= 48:
            score += 1
        if score > best_score:
            best_score = score
            best = text
    return _clean_name(best)


def _extract_time(text: str, received_at: str = "") -> str:
    match = DATETIME_RE.search(text)
    if match:
        return match.group(0).replace("/", "-").replace("T", " ")

    match = re.search(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b", text)
    if match:
        try:
            parsed = time.strptime(
                f"{time.localtime().tm_year} {match.group(1)} {match.group(2)} {match.group(3)}",
                "%Y %b %d %H:%M:%S",
            )
            return time.strftime("%Y-%m-%d %H:%M:%S", parsed)
        except ValueError:
            pass
    return received_at


def _parse_message(raw: str, received_at: str) -> dict[str, Any]:
    original = PRI_RE.sub("", _sanitize_raw(raw)).strip()
    text = SYSLOG_TS_RE.sub("", original).strip()

    fields: list[tuple[str, str]] = []
    payload: Any = None
    if "{" in text and "}" in text:
        try:
            payload = json.loads(text[text.find("{") : text.rfind("}") + 1])
        except (TypeError, ValueError):
            payload = None

    if isinstance(payload, dict):
        fields = _flatten_json(payload)
        joined = " ".join(value for _, value in fields)
    else:
        separator = "|" if "|" in text else "\t" if "\t" in text else ""
        parts = text.split(separator) if separator else [text]
        fields = [(f"field{index}", part.strip()) for index, part in enumerate(parts)]
        joined = " ".join(part.strip() for part in parts)

    severity = _pick_severity(_field_by_keys(fields, SEVERITY_KEYS)) or _pick_severity(joined)
    name = _clean_name(_field_by_keys(fields, NAME_KEYS))
    if not name:
        name = _guess_name(fields)
    alert_time = _extract_time(_field_by_keys(fields, TIME_KEYS) or joined)
    if not alert_time:
        alert_time = _extract_time(original, received_at)

    src = _field_by_keys(fields, SRC_KEYS)
    dst = _field_by_keys(fields, DST_KEYS)
    ips: list[str] = []
    for candidate in IP_RE.findall(joined):
        if _valid_ip(candidate) and candidate not in ips:
            ips.append(candidate)
    if not src and ips:
        src = ips[0]
    if not dst and len(ips) > 1:
        dst = ips[1]

    alert_id = _field_by_keys(fields, ID_KEYS)
    signature = alert_id or re.sub(r"\s+", " ", text.strip().lower())
    digest = hashlib.sha1(signature.encode("utf-8", "replace")).hexdigest()[:16]

    return {
        "id": digest,
        "received_at": received_at,
        "time": alert_time,
        "severity": severity,
        "severityName": SEVERITY_NAMES[severity],
        "name": name or "天眼告警",
        "src": src if _valid_ip(src) else "",
        "dst": dst if _valid_ip(dst) else "",
        "raw": text[:600],
        "isAlert": severity >= 2 or bool(ALERT_HINT_RE.search(joined)),
    }


def _prune_stats_locked() -> None:
    global _ALERTS
    cutoff_day = time.strftime(
        "%Y-%m-%d", time.localtime(time.time() - RETENTION_DAYS * 86400)
    )
    for day in list(_STATS):
        if day < cutoff_day:
            _STATS.pop(day, None)
    _ALERTS = deque(
        (alert for alert in _ALERTS if str(alert.get("received_at") or "")[:10] >= cutoff_day),
        maxlen=MAX_ALERTS,
    )
    seen_cutoff = time.time() - max(DEDUPE_SECONDS, 3600)
    for key, timestamp in list(_SEEN.items()):
        if timestamp < seen_cutoff:
            _SEEN.pop(key, None)


def _append_log_locked(received_at: str, raw: str) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(f"{received_at}\t{raw}\n")


def _prune_log_locked() -> None:
    global _LAST_PRUNE
    _LAST_PRUNE = time.time()
    _prune_stats_locked()
    if not LOG_PATH.exists():
        return

    cutoff = time.time() - RETENTION_DAYS * 86400
    kept: list[str] = []
    try:
        with LOG_PATH.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stamp = line[:19]
                try:
                    timestamp = time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M:%S"))
                except (TypeError, ValueError, OverflowError):
                    kept.append(line)
                    continue
                if timestamp >= cutoff:
                    kept.append(line)
        temp_path = LOG_PATH.with_suffix(LOG_PATH.suffix + ".tmp")
        temp_path.write_text("".join(kept), encoding="utf-8")
        os.replace(temp_path, LOG_PATH)
    except OSError:
        return


def _record_alert_locked(parsed: dict[str, Any], received_at: str) -> bool:
    key = parsed["id"]
    now = time.time()
    previous = _SEEN.get(key)
    if previous is not None and now - previous < DEDUPE_SECONDS:
        return False
    _SEEN[key] = now

    _ALERTS.append(
        {
            "id": key,
            "received_at": received_at,
            "time": parsed["time"],
            "severity": parsed["severity"],
            "severityName": parsed["severityName"],
            "name": parsed["name"],
            "src": parsed["src"],
            "dst": parsed["dst"],
            "raw": parsed["raw"],
        }
    )
    day = received_at[:10]
    bucket = _STATS.setdefault(day, {})
    bucket[parsed["severity"]] = bucket.get(parsed["severity"], 0) + 1
    return True


def _ingest_locked(raw: str, received_at: str) -> tuple[dict[str, Any] | None, bool]:
    raw = _sanitize_raw(raw)
    if not raw:
        return None, False

    _append_log_locked(received_at, raw)
    parsed = _parse_message(raw, received_at)
    if not parsed["isAlert"]:
        return None, False
    recorded = _record_alert_locked(parsed, received_at)
    return parsed, recorded


def _load_log_locked() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    if not LOG_PATH.exists():
        return

    cutoff = time.time() - RETENTION_DAYS * 86400
    try:
        with LOG_PATH.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if "\t" not in line:
                    continue
                stamp, raw = line.rstrip("\n").split("\t", 1)
                try:
                    timestamp = time.mktime(time.strptime(stamp[:19], "%Y-%m-%d %H:%M:%S"))
                except (TypeError, ValueError, OverflowError):
                    continue
                if timestamp < cutoff:
                    continue
                parsed = _parse_message(raw, stamp)
                if not parsed["isAlert"]:
                    continue
                key = parsed["id"]
                previous = _SEEN.get(key)
                if previous is not None and timestamp - previous < DEDUPE_SECONDS:
                    continue
                _SEEN[key] = timestamp
                _ALERTS.append(
                    {
                        "id": key,
                        "received_at": stamp,
                        "time": parsed["time"],
                        "severity": parsed["severity"],
                        "severityName": parsed["severityName"],
                        "name": parsed["name"],
                        "src": parsed["src"],
                        "dst": parsed["dst"],
                        "raw": parsed["raw"],
                    }
                )
                day = stamp[:10]
                bucket = _STATS.setdefault(day, {})
                bucket[parsed["severity"]] = bucket.get(parsed["severity"], 0) + 1
    except OSError:
        return


class QaxSyslogServer:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.running = False
        self.error = ""
        self.received = 0
        self.ignored = 0
        self.deduped = 0
        self.last_received_at = ""
        self.last_peer = ""

    def start(self) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((self.host, self.port))
            sock.settimeout(1.0)
        except OSError as exc:
            self.error = f"UDP {self.host}:{self.port} 绑定失败：{exc}"
            return False

        self.sock = sock
        self.running = True
        self.thread = threading.Thread(target=self._run, name="qax-syslog", daemon=True)
        self.thread.start()
        return True

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                data, address = self.sock.recvfrom(65535) if self.sock else (b"", None)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self.stop_event.is_set():
                    self.error = f"接收线程已停止：{exc}"
                break
            except Exception:  # noqa: BLE001
                continue
            if not data:
                continue

            received_at = time.strftime("%Y-%m-%d %H:%M:%S")
            raw = data.decode("utf-8", "replace")
            with _LOCK:
                self.received += 1
                self.last_received_at = received_at
                self.last_peer = f"{address[0]}:{address[1]}" if address else ""
                parsed, recorded = _ingest_locked(raw, received_at)
                if parsed is None:
                    self.ignored += 1
                elif not recorded:
                    self.deduped += 1
                if time.time() - _LAST_PRUNE > 6 * 3600:
                    _prune_log_locked()
        self.running = False

    def stop(self) -> None:
        self.stop_event.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        if self.thread is not None and self.thread.is_alive():
            self.thread.join(timeout=2)
        self.running = False


def _server_status_locked() -> dict[str, Any]:
    server = _SERVER
    return {
        "enabled": bool(server and server.running),
        "error": server.error if server else "",
        "host": server.host if server else DEFAULT_HOST,
        "port": server.port if server else DEFAULT_PORT,
        "received": server.received if server else 0,
        "ignored": server.ignored if server else 0,
        "deduped": server.deduped if server else 0,
        "lastReceived": server.last_received_at if server else "",
        "lastPeer": server.last_peer if server else "",
        "logPath": LOG_PATH.name,
        "retentionDays": RETENTION_DAYS,
    }


def start_syslog_server() -> dict[str, Any]:
    global _SERVER
    with _LOCK:
        if _SERVER is not None:
            return _server_status_locked()

        _load_log_locked()
        _prune_log_locked()
        server = QaxSyslogServer(DEFAULT_HOST, DEFAULT_PORT)
        server.start()
        _SERVER = server
        return _server_status_locked()


def stop_syslog_server() -> None:
    global _SERVER
    with _LOCK:
        server = _SERVER
        _SERVER = None
    if server is not None:
        server.stop()


def get_threat_snapshot(limit: int = 6) -> dict[str, Any]:
    with _LOCK:
        today = time.strftime("%Y-%m-%d")
        counts = _STATS.get(today, {})
        severity = [
            {
                "level": level,
                "name": SEVERITY_NAMES[level],
                "value": counts.get(level, 0),
            }
            for level in (5, 4, 3, 2, 1, 0)
        ]
        items: list[dict[str, Any]] = []
        for alert in reversed(_ALERTS):
            items.append(dict(alert))
            if len(items) >= limit:
                break

        status = _server_status_locked()
        if not status.get("lastReceived") and _ALERTS:
            status["lastReceived"] = _ALERTS[-1].get("received_at", "")
        status.update(
            {
                "today": sum(counts.values()),
                "total": sum(sum(bucket.values()) for bucket in _STATS.values()),
                "severity": severity,
                "items": items,
            }
        )
        return status

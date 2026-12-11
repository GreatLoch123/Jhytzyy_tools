from __future__ import annotations

import json
import re
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .db import locate_stats
from .qax_syslog import get_threat_snapshot
from .topology import (
    SwitchRow,
    enrich_topology_from_zabbix,
    get_host_items,
    load_switch_rows_from_database,
    load_zabbix_alerts,
    load_zabbix_client,
)


CACHE_SECONDS = 20
_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, Any] = {"timestamp": 0.0, "data": None}
_PORT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "screen_ports.json"

IN_KEY_RE = re.compile(r"net\.if\.in\[[^\]]*?(\d+)\]", re.IGNORECASE)
OUT_KEY_RE = re.compile(r"net\.if\.out\[[^\]]*?(\d+)\]", re.IGNORECASE)
SPEED_KEY_RE = re.compile(r"net\.if\.speed\[[^\]]*?(\d+)\]", re.IGNORECASE)
INTERFACE_NAME_RE = re.compile(r"Interface\s+(.+?)(?:\((.*?)\))?\s*:", re.IGNORECASE)
DISK_KEY_RE = re.compile(r"^vfs\.fs\.size\[(.*),(pused|used|total)\]$", re.IGNORECASE)

SERVER_MEMORY_KEYS = {"vm.memory.util", "vm.memory.utilization"}
MEMORY_SIZE_KEYS = {
    "vm.memory.size[used]",
    "vm.memory.size[total]",
    "vm.memory.size[available]",
    "vm.memory.size[pavailable]",
}

# 核心交换机固定监控接口。可按端口短名 / 完整名 / ifIndex 匹配。
DEFAULT_CORE_PORT_INCLUDE = [
    "BAGG666",
    "BAGG324",
    "BAGG321",
    "BAGG310",
    "GE1/3/0/13",
    "GE1/2/0/35",
    "XGE1/2/0/46",
    "XGE1/3/0/25",
]
DEFAULT_CORE_PORT_LABELS = {
    "BAGG666": "门诊汇聚",
    "BAGG324": "内科楼二楼汇聚",
    "BAGG321": "内科楼六楼汇聚",
    "BAGG310": "外科楼汇聚",
    "GE1/3/0/13": "六号楼",
    "GE1/2/0/35": "8889段服务器",
    "XGE1/2/0/46": "95段服务器",
    "XGE1/3/0/25": "出口防火墙",
}

PORT_PREFIXES = (
    ("hundredgigabitethernet", "HGE"),
    ("fortygigabitethernet", "FGE"),
    ("twentyfivegige", "25GE"),
    ("ten-gigabitethernet", "XGE"),
    ("tengigabitethernet", "XGE"),
    ("xgigabitethernet", "XGE"),
    ("gigabitethernet", "GE"),
    ("fastethernet", "FE"),
    ("ethernet", "ETH"),
    ("bridge-aggregation", "BAGG"),
    ("vlan-interface", "VLAN"),
    ("port-channel", "PO"),
)

SEVERITY_NAMES = ["未分类", "信息", "警告", "一般", "严重", "灾难"]


def _normalize_name(value: Any) -> str:
    return re.sub(r"\s+", "", str(value or "")).lower()


def _fetch_all_hosts(client) -> list[dict[str, Any]]:
    return (
        client.call(
            "host.get",
            {
                "output": ["hostid", "host", "name", "status"],
                "selectInterfaces": ["ip", "type", "available", "error"],
                "limit": 20000,
            },
        )
        or []
    )


def _resolve_switch_hosts(
    rows: list[SwitchRow], all_hosts: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """按管理 IP 匹配 Zabbix 主机；核心交换机 IP 不一致时再按名称兜底。"""
    by_ip: dict[str, dict[str, Any]] = {}
    by_name: dict[str, dict[str, Any]] = {}
    for host in all_hosts:
        for interface in host.get("interfaces") or []:
            ip = str(interface.get("ip") or "").strip()
            if ip and ip not in by_ip:
                by_ip[ip] = host
        for key in (host.get("name"), host.get("host")):
            normalized = _normalize_name(key)
            if normalized and normalized not in by_name:
                by_name[normalized] = host

    hosts: dict[str, dict[str, Any]] = {}
    for row in rows:
        host = by_ip.get(row.ip) or by_name.get(_normalize_name(row.name))
        if host:
            hosts[row.ip] = host
    return hosts


def _host_online(host: dict[str, Any] | None) -> bool:
    if not host:
        return False
    if str(host.get("status", "0")) != "0":
        return False
    interfaces = host.get("interfaces") or []
    if not interfaces:
        return True
    return any(str(item.get("available", "0")) == "1" for item in interfaces)


def _numeric(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number:  # NaN
        return None
    return number


def _bps_to_unit(value: float, units: str) -> float:
    normalized = str(units or "").strip().lower()
    if normalized in {"kbps", "kbit/s"}:
        return value * 1_000
    if normalized in {"mbps", "mbit/s"}:
        return value * 1_000_000
    if normalized in {"gbps", "gbit/s"}:
        return value * 1_000_000_000
    return value


def _server_memory_ranking(
    client, all_hosts: list[dict[str, Any]], switch_hostids: set[str]
) -> list[dict[str, Any]]:
    """Zabbix 服务器内存占用排名：排除交换机清单中的主机，只保留 Agent 服务器。"""
    host_by_id = {
        str(host.get("hostid")): host for host in all_hosts if host.get("hostid")
    }
    items = (
        client.call(
            "item.get",
            {
                "output": ["itemid", "hostid", "name", "key_", "lastvalue", "units", "lastclock"],
                "monitored": True,
                "searchByAny": True,
                "search": {
                    "key_": [
                        "vm.memory.util",
                        "vm.memory.utilization",
                        "vm.memory.size[used]",
                        "vm.memory.size[total]",
                        "vm.memory.size[available]",
                        "vm.memory.size[pavailable]",
                    ]
                },
                "limit": 20000,
            },
        )
        or []
    )

    stats: dict[str, dict[str, float]] = {}
    for item in items:
        key = str(item.get("key_") or "").strip()
        if key not in SERVER_MEMORY_KEYS and key not in MEMORY_SIZE_KEYS:
            continue
        hostid = str(item.get("hostid") or "")
        if not hostid or hostid in switch_hostids:
            continue
        value = _numeric(item.get("lastvalue"))
        if value is None:
            continue
        stats.setdefault(hostid, {})[key] = value

    ranking: list[dict[str, Any]] = []
    for hostid, values in stats.items():
        usage = values.get("vm.memory.util")
        if usage is None:
            usage = values.get("vm.memory.utilization")
        if usage is None:
            pavailable = values.get("vm.memory.size[pavailable]")
            if pavailable is not None:
                usage = 100 - pavailable
        if usage is None:
            continue

        total = values.get("vm.memory.size[total]")
        used = values.get("vm.memory.size[used]")
        available = values.get("vm.memory.size[available]")
        if used is None and total is not None and available is not None:
            used = total - available

        host = host_by_id.get(hostid, {})
        ip = ""
        for interface in host.get("interfaces") or []:
            if interface.get("ip"):
                ip = str(interface.get("ip"))
                break

        ranking.append(
            {
                "name": host.get("name") or host.get("host") or hostid,
                "host": host.get("host") or "",
                "ip": ip,
                "usage": round(usage, 1),
                "usedBytes": round(used) if used is not None else None,
                "totalBytes": round(total) if total is not None else None,
            }
        )

    ranking.sort(key=lambda item: (-item["usage"], item["name"]))
    return ranking


def _server_disk_ranking(
    client, all_hosts: list[dict[str, Any]], switch_hostids: set[str]
) -> list[dict[str, Any]]:
    """Zabbix 服务器磁盘占用排名：每台服务器取使用率最高的磁盘分区。"""
    host_by_id = {
        str(host.get("hostid")): host for host in all_hosts if host.get("hostid")
    }
    items = (
        client.call(
            "item.get",
            {
                "output": ["itemid", "hostid", "name", "key_", "lastvalue", "units", "lastclock"],
                "monitored": True,
                "search": {"key_": ["vfs.fs.size["]},
                "limit": 20000,
            },
        )
        or []
    )

    stats: dict[str, dict[str, dict[str, float]]] = {}
    for item in items:
        match = DISK_KEY_RE.match(str(item.get("key_") or "").strip())
        if not match:
            continue
        hostid = str(item.get("hostid") or "")
        if not hostid or hostid in switch_hostids:
            continue
        value = _numeric(item.get("lastvalue"))
        if value is None:
            continue
        mount = match.group(1).strip() or "?"
        mode = match.group(2).lower()
        stats.setdefault(hostid, {}).setdefault(mount, {})[mode] = value

    ranking: list[dict[str, Any]] = []
    for hostid, mounts in stats.items():
        best: dict[str, Any] | None = None
        for mount, values in mounts.items():
            usage = values.get("pused")
            if usage is None:
                used = values.get("used")
                total = values.get("total")
                if used is not None and total:
                    usage = used / total * 100
            if usage is None:
                continue
            if best is None or usage > best["usage"]:
                best = {
                    "mount": mount,
                    "usage": usage,
                    "usedBytes": values.get("used"),
                    "totalBytes": values.get("total"),
                }
        if best is None:
            continue

        host = host_by_id.get(hostid, {})
        ip = ""
        for interface in host.get("interfaces") or []:
            if interface.get("ip"):
                ip = str(interface.get("ip"))
                break

        ranking.append(
            {
                "name": host.get("name") or host.get("host") or hostid,
                "host": host.get("host") or "",
                "ip": ip,
                "mount": best["mount"],
                "usage": round(best["usage"], 1),
                "usedBytes": round(best["usedBytes"]) if best["usedBytes"] is not None else None,
                "totalBytes": round(best["totalBytes"]) if best["totalBytes"] is not None else None,
            }
        )

    ranking.sort(key=lambda item: (-item["usage"], item["name"]))
    return ranking


def _dedicated_lines(client, all_hosts: list[dict[str, Any]]) -> dict[str, Any]:
    """读取 Jumpserve 堡垒机上的专线 ICMP 检测项。"""
    host = None
    for candidate in all_hosts:
        names = {_normalize_name(candidate.get("name")), _normalize_name(candidate.get("host"))}
        if any("jumpserve" in name for name in names):
            host = candidate
            break
    if host is None:
        return {"items": [], "error": "未找到 Jumpserve 堡垒机"}

    items = (
        client.call(
            "item.get",
            {
                "output": ["itemid", "name", "key_", "lastvalue", "units", "lastclock"],
                "hostids": [host.get("hostid")],
                "monitored": True,
                "searchByAny": True,
                "search": {"name": ["专线", "专网", "医保"]},
                "limit": 100,
            },
        )
        or []
    )

    now = time.time()
    lines: list[dict[str, Any]] = []
    for item in items:
        key = str(item.get("key_") or "").strip()
        if not key.lower().startswith("icmpping["):
            continue
        target_match = re.search(r"icmpping\[([^,\]]+)", key, re.IGNORECASE)
        target = target_match.group(1).strip() if target_match else ""
        name = re.sub(r"检测$", "", re.sub(r"^机房", "", str(item.get("name") or "").strip())).strip()
        value = _numeric(item.get("lastvalue"))
        try:
            lastclock = int(item.get("lastclock") or 0)
        except (TypeError, ValueError):
            lastclock = 0

        stale = bool(lastclock and now - lastclock > 900)
        if stale or value is None:
            status = "unknown"
        elif value > 0:
            status = "online"
        else:
            status = "offline"

        lines.append(
            {
                "id": f"line:{item.get('itemid')}",
                "name": name or key,
                "target": target,
                "status": status,
                "online": status == "online" if status != "unknown" else None,
                "value": value,
                "lastclock": lastclock,
                "stale": stale,
                "itemid": str(item.get("itemid") or ""),
            }
        )

    lines.sort(key=lambda line: int(line["itemid"] or 0))
    if not lines:
        return {"host": host.get("name") or host.get("host"), "items": [], "error": "未找到专线 ICMP 监控项"}
    return {"host": host.get("name") or host.get("host"), "items": lines, "error": ""}


def _short_port(port: str) -> str:
    value = str(port or "").strip()
    lowered = value.lower()
    for prefix, replacement in PORT_PREFIXES:
        if lowered.startswith(prefix):
            return replacement + value[len(prefix) :]
    return value


def _interface_label(port: str, description: str) -> str:
    short = _short_port(port)
    description = re.sub(r"^to[_-]?", "", str(description or "").strip(), flags=re.IGNORECASE)
    description = description.replace("_", " ").strip()
    lowered = description.lower()
    if lowered in {"", "interface"} or lowered == f"{str(port).strip().lower()} interface":
        description = ""
    return f"{short} {description}".strip()


def _port_key(value: Any) -> str:
    return re.sub(r"\s+", "", str(value or "")).lower()


def _load_port_config() -> dict[str, Any]:
    """读取可选的核心接口配置。

    默认固定监控 8 个接口并显示中文名称；screen_ports.json 可用于覆盖
    include（接口清单）、labels（显示名）和 trendTop（趋势图接口数量）。
    """
    config: dict[str, Any] = {
        "labels": {},
        "include": list(DEFAULT_CORE_PORT_INCLUDE),
        "trendTop": len(DEFAULT_CORE_PORT_INCLUDE),
        "error": "",
    }
    try:
        raw = json.loads(_PORT_CONFIG_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return config
    except Exception as exc:  # noqa: BLE001
        config["error"] = f"screen_ports.json 读取失败：{exc}"
        return config

    if not isinstance(raw, dict):
        config["error"] = "screen_ports.json 顶层必须是 JSON 对象"
        return config

    labels = raw.get("labels")
    if isinstance(labels, dict):
        for key, value in labels.items():
            label = str(value or "").strip()
            if label:
                config["labels"][_port_key(key)] = label

    include = raw.get("include")
    if isinstance(include, list):
        cleaned: list[str] = []
        seen: set[str] = set()
        for value in include:
            text = str(value or "").strip()
            key = _port_key(text)
            if text and key not in seen:
                cleaned.append(text)
                seen.add(key)
        # 显式写空数组表示不限制接口，按流量取前 trendTop 个。
        config["include"] = cleaned

    default_top = len(config["include"]) or 5
    try:
        raw_top = raw.get("trendTop")
        config["trendTop"] = max(1, min(12, int(raw_top) if raw_top is not None else default_top))
    except (TypeError, ValueError):
        config["trendTop"] = default_top
    config["trendTop"] = min(config["trendTop"], len(config["include"]) or 12)
    return config


def _custom_port_label(labels: dict[str, str], entry: dict[str, Any]) -> str:
    for candidate in (
        entry.get("ifindex"),
        entry.get("port"),
        _short_port(str(entry.get("port") or "")),
        entry.get("label"),
    ):
        label = labels.get(_port_key(candidate))
        if label:
            return label
    return ""


def _traffic_trend(client, interfaces: list[dict[str, Any]]) -> dict[str, Any]:
    """读取核心接口最近 24 小时的 Zabbix 趋势数据（小时粒度，单位 Mbps）。"""
    now = int(time.time())
    current_hour = now - now % 3600
    # Zabbix 趋势按整小时落库，当前小时通常还没有数据，因此取最近 24 个完整小时。
    clocks = [current_hour - (24 - index) * 3600 for index in range(24)]
    labels = [time.strftime("%H:%M", time.localtime(clock)) for clock in clocks]

    item_ids: list[str] = []
    for entry in interfaces:
        if entry.get("inItemId"):
            item_ids.append(str(entry["inItemId"]))
        if entry.get("outItemId"):
            item_ids.append(str(entry["outItemId"]))
    if not item_ids:
        return {"labels": labels, "series": [], "error": "缺少接口流量监控项"}

    try:
        rows = client.call(
            "trend.get",
            {
                "output": ["itemid", "clock", "value_avg"],
                "itemids": item_ids,
                "time_from": clocks[0],
            },
        ) or []
    except Exception as exc:  # noqa: BLE001
        return {"labels": labels, "series": [], "error": str(exc)}

    values: dict[tuple[str, int], float] = {}
    for row in rows:
        try:
            itemid = str(row.get("itemid"))
            clock = int(float(row.get("clock") or 0))
            clock -= clock % 3600
            value = float(row.get("value_avg"))
        except (TypeError, ValueError):
            continue
        values[(itemid, clock)] = value

    series: list[dict[str, Any]] = []
    for entry in interfaces:
        in_id = str(entry.get("inItemId") or "")
        out_id = str(entry.get("outItemId") or "")
        in_series: list[float | None] = []
        out_series: list[float | None] = []
        total_series: list[float | None] = []
        for clock in clocks:
            in_bps = values.get((in_id, clock)) if in_id else None
            out_bps = values.get((out_id, clock)) if out_id else None
            in_series.append(round(in_bps / 1_000_000, 2) if in_bps is not None else None)
            out_series.append(round(out_bps / 1_000_000, 2) if out_bps is not None else None)
            if in_bps is None and out_bps is None:
                total_series.append(None)
            else:
                total_series.append(round(((in_bps or 0) + (out_bps or 0)) / 1_000_000, 2))
        series.append(
            {
                "ifindex": entry.get("ifindex"),
                "label": entry.get("label") or entry.get("port"),
                "port": entry.get("port"),
                "description": entry.get("description") or "",
                "inBps": in_series,
                "outBps": out_series,
                "totalBps": total_series,
            }
        )

    if not any(value is not None for item in series for value in item["totalBps"]):
        return {"labels": labels, "series": [], "error": "Zabbix 暂无接口趋势数据"}
    return {"labels": labels, "series": series, "error": ""}


def _core_switch(rows: list[SwitchRow]) -> SwitchRow | None:
    if not rows:
        return None
    for row in rows:
        if not row.uplink_ip:
            return row
    for row in rows:
        if "核心" in row.name:
            return row
    return min(rows, key=lambda row: row.level or 99)


def _core_interface_traffic(
    client,
    rows: list[SwitchRow],
    hosts: dict[str, dict[str, Any]],
    port_config: dict[str, Any] | None = None,
    limit: int = 8,
) -> dict[str, Any]:
    port_config = port_config or {"labels": {}, "trendTop": 5, "error": ""}
    core = _core_switch(rows)
    if core is None:
        return {"name": "", "ip": "", "matched": False, "interfaces": [], "error": "未找到核心交换机"}

    host = hosts.get(core.ip)
    if not host:
        return {
            "name": core.name,
            "ip": core.ip,
            "matched": False,
            "interfaces": [],
            "error": "核心交换机未匹配到 Zabbix 主机",
        }

    items = client.call(
        "item.get",
        {
            "output": ["itemid", "name", "key_", "lastvalue", "units", "lastclock"],
            "hostids": [host["hostid"]],
            "monitored": True,
            "searchByAny": True,
            "search": {"key_": ["net.if.in", "net.if.out", "net.if.speed", "ifSpeed"]},
            "limit": 20000,
        },
    ) or []

    interfaces: dict[str, dict[str, Any]] = {}
    now = time.time()

    def ensure(ifindex: str) -> dict[str, Any]:
        entry = interfaces.setdefault(
            ifindex,
            {
                "ifindex": ifindex,
                "port": "",
                "description": "",
                "inBps": 0.0,
                "outBps": 0.0,
                "speedBps": None,
                "lastclock": 0,
                "inItemId": "",
                "outItemId": "",
            },
        )
        return entry

    for item in items:
        key = str(item.get("key_") or "")
        name = str(item.get("name") or "")
        match = IN_KEY_RE.search(key)
        direction = "in"
        if not match:
            match = OUT_KEY_RE.search(key)
            direction = "out"
        if not match:
            match = SPEED_KEY_RE.search(key)
            direction = "speed"
        if not match:
            continue

        ifindex = match.group(1)
        entry = ensure(ifindex)
        name_match = INTERFACE_NAME_RE.search(name)
        if name_match:
            entry["port"] = entry["port"] or name_match.group(1).strip()
            entry["description"] = entry["description"] or (name_match.group(2) or "").strip()

        value = _numeric(item.get("lastvalue"))
        if value is None:
            continue
        if direction == "speed":
            entry["speedBps"] = _bps_to_unit(value, str(item.get("units") or ""))
        else:
            entry[f"{direction}Bps"] = _bps_to_unit(value, str(item.get("units") or ""))
            entry[f"{direction}ItemId"] = str(item.get("itemid") or "")
        try:
            entry["lastclock"] = max(entry["lastclock"], int(item.get("lastclock") or 0))
        except (TypeError, ValueError):
            pass

    include = [str(item).strip() for item in (port_config.get("include") or []) if str(item).strip()]
    include_index = {_port_key(item): index for index, item in enumerate(include)}
    default_labels = {_port_key(key): value for key, value in DEFAULT_CORE_PORT_LABELS.items()}
    labels = port_config.get("labels") or {}

    def match_include(entry: dict[str, Any]) -> tuple[int, str] | None:
        """按 ifIndex / 完整端口名 / 端口短名匹配固定清单。"""
        for candidate in (
            entry.get("ifindex"),
            entry.get("port"),
            _short_port(str(entry.get("port") or "")),
            entry.get("label"),
        ):
            key = _port_key(candidate)
            if key in include_index:
                return include_index[key], key
        return None

    result: list[dict[str, Any]] = []
    total_in = 0.0
    total_out = 0.0
    for entry in interfaces.values():
        inbound = entry["inBps"] or 0.0
        outbound = entry["outBps"] or 0.0
        total = inbound + outbound
        matched = match_include(entry) if include_index else None
        if include_index:
            # 固定清单模式下，选中的接口即使当前 0 流量也保留。
            if matched is None:
                continue
        elif total <= 0:
            continue

        speed = entry["speedBps"]
        utilization = round(total / speed * 100, 1) if speed and speed > 0 else None
        label = _interface_label(entry["port"], entry["description"])
        item = {
            "ifindex": entry["ifindex"],
            "port": entry["port"] or f"ifIndex {entry['ifindex']}",
            "description": entry["description"],
            "label": label,
            "inBps": round(inbound, 1),
            "outBps": round(outbound, 1),
            "totalBps": round(total, 1),
            "speedBps": round(speed, 1) if speed else None,
            "utilization": utilization,
            "stale": bool(entry["lastclock"] and now - entry["lastclock"] > 600),
            "inItemId": entry["inItemId"],
            "outItemId": entry["outItemId"],
        }
        if matched is not None:
            item["_order"] = matched[0]
            default_label = default_labels.get(matched[1])
            if default_label:
                item["_defaultLabel"] = default_label
        result.append(item)

    if include_index:
        result.sort(key=lambda item: item["_order"])
    else:
        result.sort(key=lambda item: item["totalBps"], reverse=True)

    for item in result:
        total_in += item["inBps"]
        total_out += item["outBps"]
        custom = _custom_port_label(labels, item) or item.pop("_defaultLabel", "")
        if custom:
            item["label"] = custom
        item.pop("_order", None)

    active_count = sum(1 for item in result if item["totalBps"] > 0)

    trend_top = min(int(port_config.get("trendTop") or 5), len(result)) or 1
    trend = _traffic_trend(client, result[:trend_top])
    trend["top"] = min(trend_top, len(result))
    trend["error"] = trend.get("error") or port_config.get("error", "")

    public_interfaces = []
    for entry in result[:limit]:
        public_interfaces.append(
            {key: value for key, value in entry.items() if key not in {"inItemId", "outItemId"}}
        )

    return {
        "name": core.name,
        "ip": core.ip,
        "host": host.get("name") or host.get("host"),
        "matched": True,
        "interfaces": public_interfaces,
        "trend": trend,
        "fixed": bool(include_index),
        "selectedCount": len(result),
        "activeCount": active_count,
        "totalInBps": round(total_in, 1),
        "totalOutBps": round(total_out, 1),
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def _build_screen_topology(rows: list[SwitchRow], hosts: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """面向大屏的紧凑横向树形布局。

    核心在左，按上联关系向右展开；超过 4 层的级联链路在同一列内纵向排列，
    避免交换机级联较深时画布被拉得过宽。
    """
    row_by_ip = {row.ip: row for row in rows}
    children: dict[str, list[SwitchRow]] = defaultdict(list)
    roots: list[SwitchRow] = []
    for row in rows:
        if row.uplink_ip and row.uplink_ip in row_by_ip and row.uplink_ip != row.ip:
            children[row.uplink_ip].append(row)
        else:
            roots.append(row)

    if not roots:
        roots = rows[:1]

    depth_by_ip: dict[str, int] = {}
    ordered: list[SwitchRow] = []

    def walk(row: SwitchRow, depth: int, visiting: set[str]) -> None:
        if row.ip in visiting or row.ip in depth_by_ip:
            return
        visiting = visiting | {row.ip}
        depth_by_ip[row.ip] = depth
        ordered.append(row)
        for child in children.get(row.ip, []):
            walk(child, depth + 1, visiting)

    for root in roots:
        walk(root, 0, set())
    for row in rows:
        if row.ip not in depth_by_ip:
            walk(row, 0, set())

    node_width = 168
    node_height = 40
    column_gap = 42
    row_gap = 10
    margin_x = 24
    margin_y = 22
    max_columns = 4

    column_by_ip = {
        ip: min(depth, max_columns - 1) for ip, depth in depth_by_ip.items()
    }
    rows_by_column: dict[int, list[SwitchRow]] = defaultdict(list)
    for row in ordered:
        rows_by_column[column_by_ip[row.ip]].append(row)
    column_count = max(column_by_ip.values(), default=0) + 1

    max_rows = max((len(items) for items in rows_by_column.values()), default=1)
    canvas_width = margin_x * 2 + column_count * node_width + (column_count - 1) * column_gap
    canvas_height = max(
        280,
        margin_y * 2 + max_rows * node_height + (max_rows - 1) * row_gap,
    )

    positioned: list[dict[str, Any]] = []
    for column in range(column_count):
        level_rows = rows_by_column.get(column, [])
        block_height = len(level_rows) * node_height + max(len(level_rows) - 1, 0) * row_gap
        start_y = (canvas_height - block_height) / 2
        for index, row in enumerate(level_rows):
            host = hosts.get(row.ip)
            positioned.append(
                {
                    "id": row.ip,
                    "name": row.name,
                    "ip": row.ip,
                    "level": depth_by_ip[row.ip] + 1,
                    "column": column,
                    "x": round(margin_x + column * (node_width + column_gap) + node_width / 2),
                    "y": round(start_y + index * (node_height + row_gap) + node_height / 2),
                    "uplinkIp": row.uplink_ip,
                    "uplinkPort": row.uplink_port,
                    "online": _host_online(host),
                    "zabbix": {"matched": bool(host)},
                }
            )

    links = []
    for row in ordered:
        if not row.uplink_ip or row.uplink_ip not in row_by_ip:
            continue
        links.append(
            {
                "id": f"{row.ip}->{row.uplink_ip}:{row.uplink_port or 'uplink'}",
                "source": row.ip,
                "target": row.uplink_ip,
                "sourcePort": row.uplink_port,
                "status": row.status,
                "bandwidth": "未知",
            }
        )

    return {
        "switches": positioned,
        "links": links,
        "canvas": {"width": round(canvas_width), "height": round(canvas_height)},
        "layout": {
            "orientation": "compact-horizontal",
            "nodeWidth": node_width,
            "nodeHeight": node_height,
            "columnGap": column_gap,
            "rowGap": row_gap,
        },
        "meta": {
            "source": "database",
            "switchCount": len(positioned),
            "linkCount": len(links),
        },
    }


def _attach_dedicated_lines(
    topology: dict[str, Any], lines: list[dict[str, Any]], core_ip: str
) -> dict[str, Any]:
    """把专线节点放到核心交换机左侧，并建立直连链路。"""
    if not lines or not core_ip:
        return topology
    switches = topology.get("switches") or []
    core = next((node for node in switches if node.get("id") == core_ip), None)
    if core is None:
        return topology

    layout = topology.setdefault("layout", {})
    node_height = int(layout.get("nodeHeight") or 40)
    line_width = 132
    column_gap = 24
    shift = line_width + column_gap

    for switch in switches:
        switch["x"] = round(float(switch.get("x") or 0) + shift, 1)

    canvas = topology.setdefault("canvas", {})
    canvas_height = float(canvas.get("height") or 0)
    canvas["width"] = round(float(canvas.get("width") or 0) + shift, 1)

    line_gap = 14
    block_height = len(lines) * node_height + max(len(lines) - 1, 0) * line_gap
    start_y = float(core.get("y") or canvas_height / 2) - block_height / 2
    if canvas_height:
        start_y = max(18.0, min(start_y, canvas_height - 18.0 - block_height))

    line_x = 24 + line_width / 2
    positioned: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        status = str(line.get("status") or "unknown")
        positioned.append(
            {
                "id": line.get("id"),
                "name": line.get("name") or line.get("target") or "专线",
                "ip": line.get("target") or "",
                "target": line.get("target") or "",
                "kind": "line",
                "width": line_width,
                "height": node_height,
                "x": round(line_x, 1),
                "y": round(
                    start_y + index * (node_height + line_gap) + node_height / 2, 1
                ),
                "online": line.get("online"),
                "status": status,
                "itemId": line.get("itemid") or "",
                "uplinkIp": core_ip,
                "uplinkPort": "专线",
                "zabbix": {"matched": status != "unknown"},
            }
        )

    link_status = {"online": "up", "offline": "down", "unknown": "unknown"}
    center = (len(positioned) - 1) / 2
    line_links = [
        {
            "id": f"{node['id']}->{core_ip}:line",
            "source": node["id"],
            "target": core_ip,
            "sourcePort": "专线",
            "status": link_status.get(str(line.get("status")), "unknown"),
            "kind": "line",
            "bandwidth": "专线",
            "targetOffset": round((index - center) * 8, 1),
        }
        for index, (node, line) in enumerate(zip(positioned, lines))
    ]

    topology["lines"] = positioned
    topology["links"] = list(topology.get("links") or []) + line_links
    meta = topology.setdefault("meta", {})
    meta["lineCount"] = len(positioned)
    meta["lineDown"] = sum(1 for line in lines if line.get("status") == "offline")
    meta["lineUnknown"] = sum(1 for line in lines if line.get("status") == "unknown")
    meta["switchLinkCount"] = len(topology["links"]) - len(line_links)
    meta["lineLinkCount"] = len(line_links)
    meta["linkCount"] = len(topology["links"])
    layout["lineWidth"] = line_width
    return topology


def _severity_distribution(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts = [0] * 6
    for alert in alerts:
        severity = max(0, min(5, int(alert.get("severity") or 0)))
        counts[severity] += 1
    return [
        {
            "name": SEVERITY_NAMES[index],
            "value": counts[index],
            "severity": index,
        }
        for index in range(5, -1, -1)
    ]


def _screen_state(rows: list[SwitchRow]) -> dict[str, Any]:
    try:
        stats = locate_stats()
    except Exception as exc:  # noqa: BLE001
        stats = {"error": str(exc)}
    return {
        "totalHosts": stats.get("totalHosts", 0),
        "inventoryCount": stats.get("inventoryCount", 0),
        "online": stats.get("online", 0),
        "registered": stats.get("registered", 0),
        "unregistered": stats.get("unregistered", 0),
        "userCount": stats.get("userCount", 0),
        "lastCollection": stats.get("lastCollection", ""),
    }


def _build_screen_data() -> dict[str, Any]:
    rows = load_switch_rows_from_database()
    client = load_zabbix_client()
    generated_at = time.strftime("%Y-%m-%d %H:%M:%S")

    data: dict[str, Any] = {
        "generated_at": generated_at,
        "zabbix": {"enabled": client is not None},
        "topology": _build_screen_topology(rows, {}),
        "summary": {
            "total": len(rows),
            "online": 0,
            "offline": len(rows),
            "alarmCount": 0,
            "linkDown": 0,
        },
        "terminals": _screen_state(rows),
        "alerts": {"items": [], "severity": []},
        "memory": [],
        "disk": [],
        "traffic": {"name": "", "interfaces": []},
    }

    try:
        data["threat"] = get_threat_snapshot()
    except Exception as exc:  # noqa: BLE001
        data["threat"] = {"enabled": False, "error": str(exc), "items": [], "severity": []}

    if client is None:
        data["topology"]["meta"]["zabbix"] = {"enabled": False, "reason": "ZABBIX_TOKEN 未设置"}
        return data

    try:
        all_hosts = _fetch_all_hosts(client)
        hosts = _resolve_switch_hosts(rows, all_hosts)
    except Exception as exc:  # noqa: BLE001
        all_hosts = []
        hosts = {}
        data["zabbix"]["error"] = str(exc)

    lines_result: dict[str, Any] = {"items": [], "error": ""}
    try:
        lines_result = _dedicated_lines(client, all_hosts)
    except Exception as exc:  # noqa: BLE001
        lines_result = {"items": [], "error": str(exc)}
    data["lines"] = lines_result
    data["zabbix"]["dedicatedLines"] = {
        "count": len(lines_result.get("items") or []),
        "error": lines_result.get("error", ""),
    }

    data["zabbix"]["matchedHosts"] = len(hosts)
    data["zabbix"]["switchCount"] = len(rows)
    online = sum(1 for row in rows if _host_online(hosts.get(row.ip)))
    data["summary"]["online"] = online
    data["summary"]["offline"] = max(len(rows) - online, 0)

    topology = _build_screen_topology(rows, hosts)
    try:
        items_by_host = get_host_items(client, [host["hostid"] for host in hosts.values()])
        topology = enrich_topology_from_zabbix(
            topology,
            rows,
            client,
            hosts_by_ip=hosts,
            items_by_host=items_by_host,
        )
        for switch in topology["switches"]:
            switch["online"] = _host_online(hosts.get(switch["ip"]))
        topology["meta"]["collector"] = "database+zabbix"
    except Exception as exc:  # noqa: BLE001
        topology["meta"]["zabbix"] = {"enabled": False, "error": str(exc)}

    core = _core_switch(rows)
    topology = _attach_dedicated_lines(
        topology,
        lines_result.get("items") or [],
        core.ip if core else "",
    )
    data["topology"] = topology
    data["summary"]["linkDown"] = sum(
        1
        for link in topology["links"]
        if link.get("status") == "down" and link.get("kind") != "line"
    )

    switch_hostids = {
        str(host.get("hostid")) for host in hosts.values() if host.get("hostid")
    }
    try:
        data["memory"] = _server_memory_ranking(client, all_hosts, switch_hostids)
    except Exception as exc:  # noqa: BLE001
        data["memoryError"] = str(exc)

    try:
        data["disk"] = _server_disk_ranking(client, all_hosts, switch_hostids)
    except Exception as exc:  # noqa: BLE001
        data["diskError"] = str(exc)

    try:
        data["traffic"] = _core_interface_traffic(
            client, rows, hosts, port_config=_load_port_config()
        )
    except Exception as exc:  # noqa: BLE001
        data["traffic"] = {"name": "", "interfaces": [], "error": str(exc)}

    alerts_result = load_zabbix_alerts()
    alerts = sorted(
        alerts_result.get("alerts") or [],
        key=lambda item: (-int(item.get("severity") or 0), -int(item.get("clock") or 0)),
    )
    data["summary"]["alarmCount"] = len(alerts)
    data["alerts"] = {
        "enabled": alerts_result.get("enabled", False),
        "error": alerts_result.get("error", ""),
        "updated_at": alerts_result.get("updated_at", ""),
        "items": alerts,
        "severity": _severity_distribution(alerts),
    }

    return data


def load_screen_data(force: bool = False) -> dict[str, Any]:
    """大屏聚合数据，带短时缓存，避免轮询时反复请求 Zabbix。"""
    now = time.time()
    with _CACHE_LOCK:
        cached = _CACHE.get("data")
        if not force and cached and now - float(_CACHE.get("timestamp") or 0) < CACHE_SECONDS:
            return cached
        data = _build_screen_data()
        data["cached_seconds"] = CACHE_SECONDS
        _CACHE["timestamp"] = time.time()
        _CACHE["data"] = data
        return data

from __future__ import annotations

import argparse
import logging
import sys

from app.collector import DiscoveryScheduler
from app.config import COLLECTION_LOG_PATH, LOG_DIR
from app.db import bootstrap_switches_from_workbook, init_db, sync_auto_port_filters
from app.http_server import create_server
from app.qax_syslog import start_syslog_server, stop_syslog_server


def main() -> int:
    parser = argparse.ArgumentParser(description="医院网络综合管理台后端服务")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    LOG_DIR.mkdir(exist_ok=True)
    logging.basicConfig(
        filename=COLLECTION_LOG_PATH,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        encoding="utf-8",
    )
    init_db()
    switch_bootstrap = bootstrap_switches_from_workbook()
    if switch_bootstrap["reason"] in {"workbook_unavailable", "workbook_empty"}:
        logging.warning(
            "交换机清单未从旧工作簿初始化：%s；可在采集设置中手动新增设备",
            switch_bootstrap.get("error") or switch_bootstrap["reason"],
        )
    sync_auto_port_filters()

    scheduler = DiscoveryScheduler()
    scheduler.start()

    syslog_status = start_syslog_server()
    if syslog_status.get("error"):
        logging.warning("天眼 Syslog 接收服务未启动：%s", syslog_status["error"])
        print(f"天眼 Syslog 接收服务未启动：{syslog_status['error']}")
    else:
        print(
            f"天眼 Syslog 接收: UDP {syslog_status['host']}:{syslog_status['port']}"
            f" -> {syslog_status['logPath']}（保留 {syslog_status['retentionDays']} 天）"
        )

    server = create_server(args.host, args.port)
    print(f"医院网络综合管理台已启动: http://{args.host}:{args.port}")
    print("自动发现：默认关闭，可在采集设置中启用并设置间隔")
    print("功能页面: 拓扑 / 网址导航 / IP定位 / 远程检测 / 采集设置")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止")
    finally:
        scheduler.stop()
        stop_syslog_server()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

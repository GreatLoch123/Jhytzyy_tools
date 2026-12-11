from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import db
from app.topology import SwitchRow, load_topology


class SwitchInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.original_db_path = db.DB_PATH
        db.DB_PATH = Path(self.temp_dir.name) / "test.db"
        self.addCleanup(setattr, db, "DB_PATH", self.original_db_path)
        db.init_db()

    @staticmethod
    def sample_rows() -> list[SwitchRow]:
        return [
            SwitchRow("核心交换机", "192.0.2.1", "", "", "readonly", 1, "up"),
            SwitchRow(
                "二楼交换机",
                "192.0.2.2",
                "192.0.2.1",
                "GigabitEthernet1/0/48",
                "readonly",
                2,
                "down",
            ),
        ]

    def test_bootstrap_imports_only_when_database_is_empty(self) -> None:
        with patch.object(db, "parse_switch_rows", return_value=self.sample_rows()) as parser:
            result = db.bootstrap_switches_from_workbook(Path("legacy.xlsx"))

        self.assertTrue(result["initialized"])
        self.assertEqual(result["total"], 2)
        parser.assert_called_once_with(Path("legacy.xlsx"))
        self.assertEqual([row["status"] for row in db.list_switches()], ["up", "down"])

        with patch.object(db, "parse_switch_rows", side_effect=AssertionError("must not reread")):
            repeated = db.bootstrap_switches_from_workbook(Path("legacy.xlsx"))
        self.assertEqual(repeated["reason"], "already_initialized")
        self.assertEqual(len(db.list_switches()), 2)

    def test_nonempty_database_is_preserved_without_reading_workbook(self) -> None:
        original = db.create_switch(
            {
                "name": "本地维护设备",
                "ip": "192.0.2.9",
                "uplink_ip": "",
                "uplink_port": "",
                "level": 1,
                "role": "core",
                "snmp_community": "private-readonly",
                "enabled": False,
                "status": "up",
            }
        )
        with patch.object(db, "parse_switch_rows", side_effect=AssertionError("must preserve DB")):
            result = db.bootstrap_switches_from_workbook(Path("legacy.xlsx"))

        self.assertEqual(result["reason"], "existing_database_preserved")
        self.assertEqual(db.list_switches(), [original])

    def test_failed_import_does_not_mark_migration_complete(self) -> None:
        with patch.object(db, "parse_switch_rows", side_effect=FileNotFoundError("missing")):
            result = db.bootstrap_switches_from_workbook(Path("legacy.xlsx"))
        self.assertEqual(result["reason"], "workbook_unavailable")
        with db.connect() as conn:
            marker = conn.execute(
                "SELECT value FROM app_metadata WHERE key='switch_inventory_bootstrap_v1'"
            ).fetchone()
        self.assertIsNone(marker)

    def test_topology_is_built_from_database_records(self) -> None:
        for row in self.sample_rows():
            db.create_switch(
                {
                    "name": row.name,
                    "ip": row.ip,
                    "uplink_ip": row.uplink_ip,
                    "uplink_port": row.uplink_port,
                    "snmp_community": row.snmp_community,
                    "level": row.level,
                    "status": row.status,
                    "role": "both",
                    "enabled": True,
                }
            )

        with patch("app.topology.load_zabbix_client", return_value=None):
            topology = load_topology()

        self.assertEqual(topology["meta"]["source"], "database")
        self.assertEqual(topology["meta"]["switchCount"], 2)
        self.assertEqual(topology["links"][0]["status"], "down")
        self.assertEqual(topology["switches"][1]["name"], "二楼交换机")

    def test_switch_updates_cover_topology_and_collection_fields(self) -> None:
        switch = db.create_switch(
            {"name": "原名称", "ip": "192.0.2.20", "level": 1}
        )
        updated = db.update_switch(
            switch["id"],
            {
                "name": "新名称",
                "uplink_ip": "192.0.2.1",
                "uplink_port": "XGE1/0/52",
                "level": 3,
                "status": "down",
                "role": "access",
                "enabled": False,
            },
        )
        self.assertEqual(updated["name"], "新名称")
        self.assertEqual(updated["uplink_port"], "XGE1/0/52")
        self.assertEqual(updated["level"], 3)
        self.assertEqual(updated["status"], "down")
        self.assertEqual(updated["role"], "access")
        self.assertEqual(updated["enabled"], 0)

    def test_existing_switch_table_gets_status_column_migration(self) -> None:
        path = Path(self.temp_dir.name) / "legacy.db"
        conn = sqlite3.connect(path)
        conn.execute(
            """CREATE TABLE switches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                ip TEXT NOT NULL UNIQUE,
                uplink_ip TEXT DEFAULT '',
                uplink_port TEXT DEFAULT '',
                snmp_community TEXT DEFAULT 'public',
                role TEXT DEFAULT 'both',
                level INTEGER DEFAULT 0,
                enabled INTEGER DEFAULT 1,
                updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
            )"""
        )
        conn.execute(
            "INSERT INTO switches (name, ip) VALUES ('legacy', '192.0.2.30')"
        )
        conn.commit()
        conn.close()

        current_path = db.DB_PATH
        db.DB_PATH = path
        try:
            db.init_db()
            row = db.list_switches()[0]
            self.assertEqual(row["status"], "up")
            self.assertEqual(row["sort_order"], 0)
        finally:
            db.DB_PATH = current_path

    def test_latest_arp_keeps_rows_from_switch_that_failed_latest_run(self) -> None:
        with db.connect() as conn:
            conn.executemany(
                """
                INSERT INTO arp_snapshots
                (switch_ip, ip, mac, if_index, if_name, collected_at, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "10.0.0.1", "aa:aa:aa:aa:aa:01", 1, "Vlan1", "2026-12-10 10:00:00", 10),
                    ("192.0.2.2", "10.0.0.2", "aa:aa:aa:aa:aa:02", 2, "GE1/0/1", "2026-12-10 10:01:00", 11),
                ],
            )
            conn.executemany(
                """
                INSERT INTO collection_switch_state
                (switch_ip, kind, last_run_id, last_collected_at)
                VALUES (?, 'arp', ?, ?)
                """,
                [
                    ("192.0.2.1", 10, "2026-12-10 10:00:00"),
                    ("192.0.2.2", 11, "2026-12-10 10:01:00"),
                ],
            )
            conn.commit()

        # 核心交换机 (run 10) 在最新一次采集失败，仍应保留它上一次的 ARP。
        latest = db.latest_arp_by_ip()
        self.assertEqual(set(latest), {"10.0.0.1", "10.0.0.2"})
        self.assertEqual(
            db.arp_switch_last_collected()["192.0.2.1"], "2026-12-10 10:00:00"
        )

    def test_history_hides_removed_and_unknown_port_rows(self) -> None:
        db.create_switch({"name": "核心", "ip": "192.0.2.1", "level": 1})
        with db.connect() as conn:
            conn.executemany(
                """
                INSERT INTO arp_changes
                (switch_ip, ip, mac, if_index, if_name, collected_at, run_id, change_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "10.0.0.1", "aa:aa:aa:aa:aa:01", 1, "Vlan1", "2026-12-10 10:00:00", 1, "first"),
                    ("192.0.2.1", "10.0.0.1", "", None, "", "2026-12-10 10:05:00", 2, "removed"),
                ],
            )
            conn.executemany(
                """
                INSERT INTO mac_changes
                (switch_ip, mac, vlan, if_index, port_name, entry_type, collected_at, run_id, change_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "aa:aa:aa:aa:aa:01", 10, 1, "GE1/0/1", "dynamic", "2026-12-10 10:00:00", 1, "first"),
                    ("192.0.2.1", "aa:aa:aa:aa:aa:01", 10, 1, "", "", "2026-12-10 10:05:00", 2, "removed"),
                ],
            )
            conn.commit()

        arp_rows = db.arp_history("10.0.0.1")
        self.assertEqual([row["change_type"] for row in arp_rows], ["first"])

        mac_rows = db.mac_history("aa:aa:aa:aa:aa:01")
        self.assertEqual([row["change_type"] for row in mac_rows], ["first"])
        self.assertEqual(mac_rows[0]["port_name"], "GE1/0/1")
        self.assertEqual(mac_rows[0]["switch_name"], "核心")

    def test_history_shows_current_binding_without_change_events(self) -> None:
        db.create_switch({"name": "核心", "ip": "192.0.2.1", "level": 1})
        with db.connect() as conn:
            conn.execute(
                """
                INSERT INTO arp_snapshots
                (switch_ip, ip, mac, if_index, if_name, collected_at, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("192.0.2.1", "10.0.0.9", "aa:aa:aa:aa:aa:09", 1, "GigabitEthernet1/0/9", "2026-09-17 08:51:54", 1),
            )
            conn.execute(
                """
                INSERT INTO collection_switch_state
                (switch_ip, kind, last_run_id, last_collected_at)
                VALUES (?, 'arp', ?, ?)
                """,
                ("192.0.2.1", 5, "2026-12-10 16:54:11"),
            )
            conn.commit()

        rows = db.arp_history("10.0.0.9")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["change_type"], "current")
        self.assertEqual(rows[0]["collected_at"], "2026-12-10 16:54:11")
        self.assertEqual(rows[0]["switch_name"], "核心")
        self.assertEqual(rows[0]["if_name"], "GigabitEthernet1/0/9")

    def test_virtual_ports_are_ignored(self) -> None:
        self.assertFalse(db.is_physical_port("Vlan-interface130"))
        self.assertFalse(db.is_physical_port("Vlanif130"))
        self.assertFalse(db.is_physical_port("NULL0"))
        self.assertFalse(db.is_physical_port("LoopBack0"))
        self.assertFalse(db.is_physical_port("BAGG66"))
        self.assertTrue(db.is_physical_port("GigabitEthernet1/0/1"))
        self.assertTrue(db.is_physical_port("Ten-GigabitEthernet1/2/0/46"))

        db.create_switch({"name": "核心", "ip": "192.0.2.1", "level": 1})
        with db.connect() as conn:
            conn.executemany(
                """
                INSERT INTO collection_switch_state
                (switch_ip, kind, last_run_id, last_collected_at)
                VALUES (?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "mac", 5, "2026-12-10 16:54:11"),
                    ("192.0.2.1", "arp", 5, "2026-12-10 16:54:11"),
                ],
            )
            conn.executemany(
                """
                INSERT INTO mac_snapshots
                (switch_ip, mac, vlan, if_index, port_name, entry_type, collected_at, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "aa:aa:aa:aa:aa:01", 1, 1, "GigabitEthernet1/0/1", "dynamic", "2026-12-10 16:54:11", 5),
                    ("192.0.2.1", "aa:aa:aa:aa:aa:02", 40, 2, "Vlan-interface40", "dynamic", "2026-12-10 16:54:11", 5),
                    ("192.0.2.1", "aa:aa:aa:aa:aa:03", 1, 3, "NULL0", "dynamic", "2026-12-10 16:54:11", 5),
                ],
            )
            conn.executemany(
                """
                INSERT INTO mac_changes
                (switch_ip, mac, vlan, if_index, port_name, entry_type, collected_at, run_id, change_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "aa:aa:aa:aa:aa:03", 1, 3, "NULL0", "dynamic", "2026-12-10 10:00:00", 1, "first"),
                ],
            )
            conn.execute(
                """
                INSERT INTO arp_changes
                (switch_ip, ip, mac, if_index, if_name, collected_at, run_id, change_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("192.0.2.1", "10.0.0.9", "aa:aa:aa:aa:aa:09", 1, "Vlan-interface130", "2026-12-10 10:00:00", 1, "first"),
            )
            conn.commit()

        # 逻辑端口不能作为接入位置参与定位。
        self.assertEqual(
            {row["mac"] for row in db.latest_mac_rows()}, {"aa:aa:aa:aa:aa:01"}
        )
        self.assertEqual(db.mac_history("aa:aa:aa:aa:aa:03"), [])
        self.assertEqual(db.mac_history("aa:aa:aa:aa:aa:02"), [])
        # ARP 记录保留，但不显示 Vlan-interface 这类逻辑接口。
        arp_rows = db.arp_history("10.0.0.9")
        self.assertEqual(len(arp_rows), 1)
        self.assertEqual(arp_rows[0]["if_name"], "")

    def test_reordering_switches_changes_topology_horizontal_order(self) -> None:
        core = db.create_switch({"name": "核心", "ip": "192.0.2.1", "level": 1})
        left = db.create_switch(
            {"name": "分支 A", "ip": "192.0.2.2", "uplink_ip": core["ip"], "level": 2}
        )
        right = db.create_switch(
            {"name": "分支 B", "ip": "192.0.2.3", "uplink_ip": core["ip"], "level": 2}
        )

        with patch("app.topology.load_zabbix_client", return_value=None):
            before = load_topology()
        before_x = {switch["ip"]: switch["x"] for switch in before["switches"]}
        db.reorder_switches([right["id"], left["id"]])

        with patch("app.topology.load_zabbix_client", return_value=None):
            after = load_topology()
        after_x = {switch["ip"]: switch["x"] for switch in after["switches"]}
        self.assertLess(before_x[left["ip"]], before_x[right["ip"]])
        self.assertLess(after_x[right["ip"]], after_x[left["ip"]])


if __name__ == "__main__":
    unittest.main()

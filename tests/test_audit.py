"""Standard-library unit tests for the Windows SSD audit port."""
from __future__ import annotations

import importlib.util
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "audit_ssd_wear.py"
SPEC = importlib.util.spec_from_file_location("audit_ssd_wear", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def attr(attr_id, name, value, thresh, raw_value, raw_string=None):
    return {
        "id": attr_id,
        "name": name,
        "value": value,
        "worst": value,
        "thresh": thresh,
        "raw": {"value": raw_value, "string": raw_string if raw_string is not None else str(raw_value)},
    }


class SmartParsingTests(unittest.TestCase):
    def test_nvme_normalization_and_host_tbw(self):
        payload = {
            "smartctl": {"exit_status": 0},
            "device": {"protocol": "NVMe", "type": "nvme"},
            "model_name": "Test NVMe",
            "smart_status": {"passed": True},
            "temperature": {"current": 45},
            "power_on_time": {"hours": 1000},
            "power_cycle_count": 17,
            "nvme_smart_health_information_log": {
                "percentage_used": 3,
                "data_units_written": 1_000_000,
                "data_units_read": 2_000_000,
                "available_spare": 100,
                "available_spare_threshold": 10,
                "media_errors": 0,
                "critical_warning": 0,
                "unsafe_shutdowns": 4,
                "num_err_log_entries": 0,
                "temperature": 46,
            },
        }
        info = audit.parse_smartctl_json(payload)
        self.assertTrue(info["available"])
        self.assertTrue(info["is_ssd"])
        self.assertTrue(info["smart_passed"])
        self.assertEqual(info["wear_pct_used"], 3)
        self.assertEqual(info["lifetime_bytes_written"], 512_000_000_000)
        self.assertAlmostEqual(info["lifetime_tbw_host"], 0.512)
        self.assertAlmostEqual(info["host_gb_per_poh_day"], 512 / (1000 / 24))
        self.assertEqual(info["media_errors"], 0)
        self.assertEqual(info["power_cycles"], 17)

    def test_sata_ssd_uses_normalized_remaining_life(self):
        payload = {
            "smartctl": {"exit_status": 4},
            "device": {"protocol": "ATA", "type": "ata"},
            "model_name": "Test SATA SSD",
            "rotation_rate": 0,
            "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [
                attr(5, "Reallocated_Sector_Ct", 100, 10, 0),
                attr(9, "Power_On_Hours", 98, 0, 1234),
                attr(12, "Power_Cycle_Count", 99, 0, 56),
                attr(177, "Wear_Leveling_Count", 95, 5, 250),
                attr(194, "Temperature_Celsius", 70, 0, 38),
                attr(231, "SSD_Life_Left", 98, 10, 0),
                attr(241, "Total_LBAs_Written", 99, 0, 987654321),
            ]},
        }
        info = audit.parse_smartctl_json(payload)
        self.assertTrue(info["is_ssd"])
        self.assertTrue(info["smart_passed"])
        self.assertEqual(info["power_on_hours"], 1234)
        self.assertEqual(info["temperature_c"], 38)
        self.assertEqual(info["endurance_remaining_pct"], 98)
        self.assertEqual(info["lbas_written_raw"], 987654321)
        self.assertEqual(info["wear_pct_used"], None)
        self.assertEqual([a["id"] for a in info["wear_attributes"]], [177, 231, 241])
        self.assertEqual(info["smartctl_exit_status"], 4)

    def test_hdd_with_lba_attribute_is_not_called_ssd(self):
        payload = {
            "smartctl": {"exit_status": 4},
            "device": {"protocol": "ATA", "type": "ata"},
            "model_name": "Test HDD",
            "rotation_rate": 7200,
            "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [
                attr(5, "Reallocated_Sector_Ct", 141, 5, 2527),
                attr(9, "Power_On_Hours", 99, 0, 29944),
                attr(241, "Total_LBAs_Written", 99, 0, 123456),
            ]},
        }
        info = audit.parse_smartctl_json(payload)
        self.assertFalse(info["is_ssd"])
        self.assertEqual(info["reallocated_sectors"], 2527)
        self.assertEqual(info["lbas_written_raw"], 123456)
        self.assertNotIn("wear_pct_used", info)
        self.assertNotIn("endurance_remaining_pct", info)


class ProcessReportTests(unittest.TestCase):
    def test_delta_classification_and_honest_physical_fields(self):
        before = {
            (10, 1): {"pid": 10, "name": "node.exe", "image": r"C:\Program Files\nodejs\node.exe", "write_bytes": 1000, "write_ops": 10, "read_bytes": 0},
            (20, 2): {"pid": 20, "name": "chrome.exe", "image": r"C:\Program Files\Google\Chrome\chrome.exe", "write_bytes": 100, "write_ops": 1, "read_bytes": 0},
            (30, 3): {"pid": 30, "name": "other.exe", "image": r"C:\Tools\other.exe", "write_bytes": 50, "write_ops": 1, "read_bytes": 0},
        }
        after = {
            (10, 1): {"pid": 10, "name": "node.exe", "image": before[(10, 1)]["image"], "write_bytes": 3000, "write_ops": 14, "read_bytes": 0},
            (20, 2): {"pid": 20, "name": "chrome.exe", "image": before[(20, 2)]["image"], "write_bytes": 700 * 1024 * 1024, "write_ops": 999, "read_bytes": 0},
            (30, 3): {"pid": 30, "name": "other.exe", "image": before[(30, 3)]["image"], "write_bytes": 40, "write_ops": 1, "read_bytes": 0},
            (40, 4): {"pid": 40, "name": "new.exe", "image": "", "write_bytes": 9_000_000, "write_ops": 9, "read_bytes": 0},
        }
        meta = {
            10: {"name": "node.exe", "path": "", "cmd": r"node C:\Users\me\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js --version"},
        }
        report = audit.build_process_report(before, after, 2.0, meta, set())
        self.assertEqual(report["sampling_window_sec"], 2.0)
        self.assertEqual(len(report["harness_processes"]), 1)
        row = report["harness_processes"][0]
        self.assertEqual((row["pid"], row["harness_id"], row["harness"]), (10, "codex", "Codex"))
        self.assertEqual(row["logical_write_delta_bytes"], 2000)
        self.assertEqual(row["active_logical_write_bytes_per_sec"], 1000.0)
        self.assertEqual(row["logical_write_ops_delta"], 4)
        self.assertIsNone(row["physical_write_bytes"])
        self.assertIsNone(row["write_amp"])
        self.assertEqual(row["physical_attribution"], "unavailable_without_privileged_ETW")
        # Negative deltas from a recycled/inconsistent sample are clamped to zero.
        other = next(r for r in report["all_processes"] if r["pid"] == 30)
        self.assertEqual(other["logical_write_delta_bytes"], 0)
        # New PIDs have no before-sample baseline and are not reported.
        self.assertFalse(any(r["pid"] == 40 for r in report["all_processes"]))
        self.assertEqual(report["heavy_non_harness_total"], 1)
        self.assertEqual(report["heavy_non_harness"][0]["name"], "chrome.exe")
        # Exclusion is applied to harness rows and also prevents them from
        # reappearing as "non-harness" heavy writers.
        filtered = audit.build_process_report(before, after, 2.0, meta, {"codex"})
        self.assertEqual(filtered["harness_processes"], [])
        self.assertNotIn(10, [r["pid"] for r in filtered["all_processes"]])

    def test_classification_aliases_and_exclusion(self):
        cp = audit.classify_process
        self.assertEqual(cp("Codex.exe")[0], "codex")
        self.assertEqual(cp("cursor.exe")[0], "cursor")
        self.assertEqual(cp("Antigravity.exe")[0], "antigravity")
        self.assertEqual(cp("agy.exe")[0], "antigravity-cli")
        self.assertEqual(cp("claude.exe", r"C:\Users\me\AppData\Local\AnthropicClaude\claude.exe")[0], "claude-desktop")
        self.assertEqual(cp("claude.exe", r"C:\Users\me\.local\bin\claude.exe")[0], "claude-code")
        self.assertEqual(cp("node.exe", command_line=r"node C:\npm\node_modules\opencode-ai\bin\opencode")[0], "opencode")
        self.assertEqual(cp("python.exe", command_line="python.exe -m aider --model x")[0], "aider")
        self.assertIsNone(cp("python.exe", command_line="python.exe -m pip list"))
        self.assertIsNone(cp("chrome.exe", command_line="chrome.exe --type=renderer"))
        ids, unknown = audit.exclude_ids(["agy,codex", "windsurf"])
        self.assertEqual(ids, {"antigravity-cli", "codex", "windsurf"})
        self.assertEqual(unknown, [])
        _, unknown = audit.exclude_ids(["not-a-real-harness"])
        self.assertEqual(unknown, ["not-a-real-harness"])


class SqliteInspectionTests(unittest.TestCase):
    def test_non_sqlite_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "fake.db"
            fake.write_text("not a database", encoding="utf-8")
            self.assertIsNone(audit.inspect_sqlite(fake))

    def test_large_rollback_db_is_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "rollback.db"
            conn = sqlite3.connect(db)
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("CREATE TABLE t (x BLOB)")
            for _ in range(5):
                conn.execute("INSERT INTO t VALUES (zeroblob(1048576))")
            conn.commit()
            conn.close()
            self.assertGreater(db.stat().st_size, 5 * 1024 * 1024)
            info = audit.inspect_sqlite(db)
            self.assertIsNotNone(info)
            self.assertEqual(info["journal_mode"], "delete")
            self.assertEqual(info["journal_mode_source"], "PRAGMA_journal_mode")
            self.assertEqual(info["inspection_method"], "sqlite3_read_only")
            self.assertEqual(info["flags"], ["non_wal_journal"])
            self.assertEqual(info["wal_bytes"], 0)

    def test_wal_db_is_not_flagged_as_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "wal.db"
            conn = sqlite3.connect(db)
            self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower(), "wal")
            conn.execute("CREATE TABLE t (x INTEGER)")
            conn.execute("INSERT INTO t VALUES (1)")
            conn.commit()
            conn.close()
            info = audit.inspect_sqlite(db)
            self.assertEqual(info["journal_mode"], "wal")
            self.assertNotIn("non_wal_journal", info["flags"])

    def test_large_freelist_is_flagged_without_vacuuming(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "free.db"
            conn = sqlite3.connect(db)
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("CREATE TABLE t (x BLOB)")
            for _ in range(56):
                conn.execute("INSERT INTO t VALUES (zeroblob(1048576))")
            conn.commit()
            conn.execute("DELETE FROM t")
            conn.commit()
            conn.close()
            before = db.stat().st_size
            info = audit.inspect_sqlite(db)
            self.assertGreaterEqual(before, 50 * 1024 * 1024)
            self.assertIn("large_freelist", info["flags"])
            self.assertGreaterEqual(info["freelist_pct"], 40.0)
            self.assertGreater(info["freelist_bytes"], 0)
            # Inspection must not shrink the DB or alter journal mode.
            self.assertEqual(db.stat().st_size, before)
            self.assertEqual(info["journal_mode"], "delete")


class FormattingAndDirectoryTests(unittest.TestCase):
    def test_human_bytes(self):
        self.assertEqual(audit.human_bytes(None), "n/a")
        self.assertEqual(audit.human_bytes(0), "0 B")
        self.assertEqual(audit.human_bytes(1024), "1.0 KiB")
        self.assertEqual(audit.human_bytes(5 * 1024 ** 3), "5.0 GiB")
        self.assertEqual(audit.human_rate(1536), "1.5 KiB/s")

    def test_directory_stats_counts_nested_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a").mkdir()
            (root / "b.txt").write_bytes(b"x" * 100)
            (root / "a" / "c.bin").write_bytes(b"y" * 250)
            stats = audit.directory_stats(root)
            self.assertEqual(stats["file_count"], 2)
            self.assertEqual(stats["size_bytes"], 350)
            self.assertIsNotNone(stats["newest_mtime"])

    def test_threshold_constants_match_documented_contract(self):
        self.assertEqual(audit.ROOT_FULL_PCT, 90.0)
        self.assertEqual(audit.SQLITE_NONWAL_MIN_BYTES, 5 * 1024 * 1024)
        self.assertEqual(audit.SQLITE_FREELIST_MIN_BYTES, 50 * 1024 * 1024)
        self.assertEqual(audit.SQLITE_FREELIST_PCT, 40.0)
        self.assertEqual(audit.HEAVY_CUM_BYTES, 500 * 1024 * 1024)
        self.assertEqual(audit.HEAVY_RATE_BYTES_S, 50 * 1024)


if __name__ == "__main__":
    unittest.main()

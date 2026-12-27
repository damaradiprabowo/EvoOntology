"""Security regression tests for SQLiteMCPServer read-only enforcement and SQLi defense."""

from __future__ import annotations

import importlib.util
import logging
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOL_SERVER_DIR = REPO_ROOT / "benchmarks" / "ddr_10k" / "tool_server"


def _load_sqlite_mcp():
    if "mcp" not in sys.modules:
        mcp_mod = types.ModuleType("mcp")
        mcp_types = types.ModuleType("mcp.types")
        mcp_types.Resource = object
        mcp_types.Tool = object
        mcp_mod.types = mcp_types
        sys.modules["mcp"] = mcp_mod
        sys.modules["mcp.types"] = mcp_types

    if "base_mcp_server" not in sys.modules:
        base_mod = types.ModuleType("base_mcp_server")

        class _StubBaseMCPServer:
            def __init__(self, server_name: str, enable_detailed_logging: bool = True):
                self.logger = logging.getLogger(server_name)

        base_mod.BaseMCPServer = _StubBaseMCPServer
        base_mod.setup_logging = lambda *args, **kwargs: None
        sys.modules["base_mcp_server"] = base_mod

    spec = importlib.util.spec_from_file_location(
        "ddr_sqlite_mcp_sec", TOOL_SERVER_DIR / "sqlite_mcp.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class TestSQLiteMCPServerSecurity(unittest.TestCase):
    def setUp(self):
        self.sqlite_mod = _load_sqlite_mcp()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test.db"
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO items (name) VALUES ('alpha'), ('beta')")
        conn.commit()
        conn.close()
        self.server = self.sqlite_mod.SQLiteMCPServer(str(self.db_path))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_select_and_describe_valid_table(self):
        res = self.server._execute_query("SELECT id, name FROM items ORDER BY id")
        self.assertEqual(res["count"], 2)
        desc = self.server._describe_table("items")
        self.assertEqual(desc["table_name"], "items")
        self.assertEqual(desc["row_count"], 2)

    def test_mutating_pragmas_are_blocked(self):
        for pragma in (
            "PRAGMA user_version = 42",
            "PRAGMA writable_schema = ON",
            "PRAGMA application_id = 1234",
            "PRAGMA journal_mode = WAL",
        ):
            with self.assertRaises((sqlite3.DatabaseError, ValueError)):
                self.server._execute_query(pragma)

        conn = sqlite3.connect(self.db_path)
        user_version = conn.execute("PRAGMA user_version").fetchone()[0]
        conn.close()
        self.assertEqual(user_version, 0)

    def test_describe_table_rejects_sql_injection(self):
        for malicious in (
            "items`); PRAGMA user_version = 9; --",
            "nonexistent",
            "items\" OR 1=1 --",
        ):
            with self.assertRaises(ValueError):
                self.server._describe_table(malicious)


if __name__ == "__main__":
    unittest.main()

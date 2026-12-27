"""Security regression tests for CodeMCPServer path traversal and symlink containment."""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOL_SERVER_DIR = REPO_ROOT / "benchmarks" / "ddr_10k" / "tool_server"


def _load_code_mcp():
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
        "ddr_code_mcp_path", TOOL_SERVER_DIR / "code_mcp.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class TestCodeMCPPathTraversalSecurity(unittest.TestCase):
    def setUp(self):
        self.code_mod = _load_code_mcp()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmpdir.name) / "data"
        self.base.mkdir()
        (self.base / "sample.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        (self.base / "sample.json").write_text(json.dumps({"a": "col a"}), encoding="utf-8")
        self.outside = Path(self.tmpdir.name) / "secret.json"
        self.outside.write_text(json.dumps({"secret": "top-secret"}), encoding="utf-8")
        self.server = self.code_mod.CodeMCPServer(str(self.base))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_list_files_blocks_path_traversal(self):
        ok = self.server._list_files(".")
        self.assertGreaterEqual(ok["count"], 1)
        for bad in ("..", "../", str(self.outside.parent)):
            with self.assertRaises(ValueError):
                self.server._list_files(bad)

    def test_get_field_description_blocks_traversal_and_symlink_escape(self):
        ok = self.server._get_field_description("sample.csv")
        self.assertEqual(ok["field_descriptions"], {"a": "col a"})

        with self.assertRaises(ValueError):
            self.server._get_field_description("../secret.json")

        link = self.base / "escape.csv"
        link.symlink_to(self.outside)
        with self.assertRaises(ValueError):
            self.server._get_field_description("escape.csv")


if __name__ == "__main__":
    unittest.main()

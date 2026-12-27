"""Security regression tests for CodeMCPServer read-only execution sandbox."""

from __future__ import annotations

import importlib.util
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
        "ddr_code_mcp_sandbox", TOOL_SERVER_DIR / "code_mcp.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class TestCodeMCPSandboxSecurity(unittest.TestCase):
    def setUp(self):
        self.code_mod = _load_code_mcp()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmpdir.name) / "data"
        self.base.mkdir()
        (self.base / "sample.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        self.server = self.code_mod.CodeMCPServer(str(self.base))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_ast_blocks_command_execution_and_write_bypasses(self):
        blocked_snippets = [
            "import subprocess\nsubprocess.run(['id'])",
            "import os\nos.system('id')",
            "open('sample.csv', 'r+')",
            "open('sample.csv', mode='w')",
            "eval('1+1')",
            "().__class__.__bases__[0].__subclasses__()",
            "import os\\nos.system('id')",
        ]
        for snippet in blocked_snippets:
            result = self.server._execute_code(snippet)
            self.assertFalse(result["success"], f"Expected snippet to be blocked: {snippet}")
            self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()

"""Security regression tests for InsightBench PythonREPL."""

import ast
from copy import deepcopy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import traceback
from typing import Dict
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
AGENT_UTILS_PATH = (
    REPO_ROOT / "benchmarks" / "insightbench" / "insightbench" / "utils" / "agent_utils.py"
)


def _load_python_repl_class():
    """Load PythonREPL from agent_utils.py without requiring optional LLM dependencies."""
    source = AGENT_UTILS_PATH.read_text(encoding="utf-8")
    module_ast = ast.parse(source, filename=str(AGENT_UTILS_PATH))
    repl_node = next(
        node for node in module_ast.body
        if isinstance(node, ast.ClassDef) and node.name == "PythonREPL"
    )
    isolated_module = ast.Module(body=[repl_node], type_ignores=[])
    namespace = {
        "ast": ast,
        "deepcopy": deepcopy,
        "Dict": Dict,
        "os": os,
        "subprocess": subprocess,
        "sys": sys,
        "tempfile": tempfile,
        "threading": threading,
        "traceback": traceback,
    }
    exec(compile(isolated_module, str(AGENT_UTILS_PATH), "exec"), namespace)
    return namespace["PythonREPL"]


PythonREPL = _load_python_repl_class()


class TestInsightBenchPythonREPLSecurity(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name).resolve()
        self.workdir = self.root / "work"
        self.workdir.mkdir()
        (self.workdir / "data.txt").write_text("hello-insightbench", encoding="utf-8")
        self.outside_secret = self.root / "secret.txt"
        self.outside_secret.write_text("TOP_SECRET_VALUE", encoding="utf-8")

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_benign_code_and_workdir_io_succeed(self):
        repl = PythonREPL(timeout=10)
        code = (
            "with open('data.txt', 'r') as f:\n"
            "    content = f.read()\n"
            "with open('out.txt', 'w') as f:\n"
            "    f.write(content.upper())\n"
            "print(content)\n"
        )
        out, valid, err = repl.run(code, workdir=str(self.workdir))
        self.assertTrue(valid, err)
        self.assertEqual(out.strip(), "hello-insightbench")
        self.assertEqual((self.workdir / "out.txt").read_text(encoding="utf-8"), "HELLO-INSIGHTBENCH")

    def test_dangerous_imports_and_builtins_are_blocked(self):
        repl = PythonREPL(timeout=10)
        blocked_snippets = [
            "import subprocess\nsubprocess.run(['id'])",
            "import os\nos.system('id')",
            "from os import popen\npopen('id')",
            "eval('1+1')",
            "exec('x = 1')",
            "__import__('os').system('id')",
            "().__class__.__bases__[0].__subclasses__()",
        ]
        for snippet in blocked_snippets:
            with self.subTest(snippet=snippet):
                _, valid, err = repl.run(snippet, workdir=str(self.workdir))
                self.assertFalse(valid, f"Expected snippet to be blocked: {snippet}")
                self.assertIn("SecurityError", err)

    def test_runtime_audit_hook_blocks_escape_outside_workdir(self):
        repl = PythonREPL(timeout=10)
        read_outside = f"print(open({str(self.outside_secret)!r}, 'r').read())"
        _, valid, err = repl.run(read_outside, workdir=str(self.workdir))
        self.assertFalse(valid)
        self.assertIn("PermissionError", err)

        write_outside = f"open({str(self.root / 'pwned.txt')!r}, 'w').write('x')"
        _, valid, err = repl.run(write_outside, workdir=str(self.workdir))
        self.assertFalse(valid)
        self.assertIn("PermissionError", err)
        self.assertFalse((self.root / "pwned.txt").exists())

    def test_timeout_enforced(self):
        repl = PythonREPL(timeout=1)
        _, valid, err = repl.run("while True:\n    pass", workdir=str(self.workdir))
        self.assertFalse(valid)
        self.assertIn("TimeoutError", err)


if __name__ == "__main__":
    unittest.main()

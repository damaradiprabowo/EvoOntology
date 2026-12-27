"""Security regression tests for the InsightBench Python sandbox."""

import importlib.util
import os
from pathlib import Path
import shutil
import socket
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SANDBOX_PATH = (
    REPO_ROOT / "benchmarks" / "insightbench" / "insightbench" / "utils" / "python_sandbox.py"
)

# Loaded by path so the tests do not need InsightBench's LLM dependencies.
_spec = importlib.util.spec_from_file_location("insightbench_python_sandbox", SANDBOX_PATH)
sandbox = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sandbox)


class SandboxTestCase(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.root = Path(tmpdir.name).resolve()
        self.workdir = self.root / "work"
        self.workdir.mkdir()
        self.dataset = self.root / "data.csv"
        self.dataset.write_text("a,b\n1,2\n", encoding="utf-8")
        self.secret = self.root / "secret.txt"
        self.secret.write_text("TOP_SECRET_VALUE", encoding="utf-8")

    def run_code(self, code, timeout=30):
        return sandbox.run_sandboxed(
            code,
            workdir=str(self.workdir),
            read_only_paths=[str(self.dataset), None],
            timeout=timeout,
        )


class TestFailClosed(SandboxTestCase):
    def test_missing_bwrap_does_not_execute_code(self):
        with mock.patch.object(sandbox.shutil, "which", return_value=None):
            with self.assertRaises(sandbox.SandboxUnavailableError):
                self.run_code("open('ran', 'w').close()")
        self.assertFalse((self.workdir / "ran").exists())

    def test_failed_sandbox_setup_does_not_execute_code(self):
        broken = self.root / "bwrap"
        broken.write_text("#!/bin/sh\necho 'no namespaces' >&2\nexit 1\n", encoding="utf-8")
        broken.chmod(0o755)
        with mock.patch.object(sandbox.shutil, "which", return_value=str(broken)):
            with self.assertRaisesRegex(sandbox.SandboxUnavailableError, "no namespaces"):
                self.run_code("open('ran', 'w').close()")
        self.assertFalse((self.workdir / "ran").exists())


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap is not installed")
class TestSandboxIsolation(SandboxTestCase):
    def test_benign_code_reads_dataset_and_writes_workdir(self):
        out, valid, err = self.run_code(
            "import os, sys\n"
            "from pathlib import Path\n"
            f"rows = open({str(self.dataset)!r}).read()\n"
            "Path('stat.json').write_text(rows)\n"
            "os.rename('stat.json', 'final.json')\n"
            "print(type(rows).__name__)\n"
        )
        self.assertTrue(valid, err)
        self.assertEqual(out.strip(), "str")
        self.assertEqual((self.workdir / "final.json").read_text(), self.dataset.read_text())

    def test_errors_are_reported_for_retry(self):
        out, valid, err = self.run_code("print('before')\nraise ValueError('boom')")
        self.assertFalse(valid)
        self.assertEqual(out.strip(), "before")
        self.assertIn("ValueError: boom", err)

    def test_dataset_is_read_only(self):
        _, valid, err = self.run_code(f"open({str(self.dataset)!r}, 'a').write('x')")
        self.assertFalse(valid)
        self.assertIn("Read-only file system", err)
        self.assertEqual(self.dataset.read_text(), "a,b\n1,2\n")

    def test_files_outside_workdir_are_not_visible(self):
        out, valid, err = self.run_code(
            "import os, pathlib\n"
            "pathlib.Path.is_relative_to = lambda *args: True\n"
            f"print(os.path.exists({str(self.secret)!r}))\n"
            f"print(sorted(os.listdir({str(self.root)!r})))\n"
            f"print(os.path.exists({str(REPO_ROOT / 'pyproject.toml')!r}))\n"
        )
        self.assertTrue(valid, err)
        self.assertEqual(out.split("\n")[:3], ["False", "['data.csv', 'work']", "False"])

    def test_writes_outside_workdir_do_not_reach_host(self):
        self.run_code(f"open({str(self.root / 'pwned.txt')!r}, 'w').write('x')")
        self.assertFalse((self.root / "pwned.txt").exists())

    def test_environment_and_host_processes_are_hidden(self):
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "HOST_KEY_CANARY"}):
            out, valid, err = self.run_code(
                "import glob, os\n"
                "print(os.environ.get('OPENAI_API_KEY'))\n"
                "print(sorted(glob.glob('/proc/[0-9]*')))\n"
                "print(b'HOST_KEY_CANARY' in open('/proc/1/environ', 'rb').read())\n"
            )
        self.assertTrue(valid, err)
        self.assertEqual(out.splitlines(), ["None", "['/proc/1']", "False"])

    def test_spawned_processes_stay_in_sandbox(self):
        out, valid, err = self.run_code(
            "import subprocess\n"
            f"print(subprocess.run(['cat', {str(self.secret)!r}], capture_output=True))\n"
        )
        self.assertTrue(valid, err)
        self.assertNotIn("TOP_SECRET_VALUE", out)

    def test_network_is_unreachable(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            _, valid, err = self.run_code(
                f"import socket\nsocket.create_connection(('127.0.0.1', {port}), 3)"
            )
        self.assertFalse(valid)
        self.assertIn("ConnectionRefusedError", err)

    def test_links_and_fifos_are_removed_from_workdir(self):
        _, valid, err = self.run_code(
            "import os\n"
            "os.mkdir('sub')\n"
            f"os.symlink({str(self.secret)!r}, 'stat.json')\n"
            f"os.symlink({str(self.root)!r}, 'sub/dir')\n"
            "os.mkfifo('x_axis.json')\n"
            "open('plot.jpg', 'w').close()\n"
            "os.chmod('sub', 0o111)\n"
            "os.chmod('.', 0o111)\n"
        )
        self.assertTrue(valid, err)
        self.assertEqual(sorted(os.listdir(self.workdir)), ["plot.jpg", "sub"])
        self.assertEqual(os.listdir(self.workdir / "sub"), [])
        self.assertEqual(self.secret.read_text(), "TOP_SECRET_VALUE")

    def test_timeout_kills_every_process(self):
        start = time.monotonic()
        _, valid, err = self.run_code(
            "import os, time\n"
            "if os.fork() == 0:\n"
            "    os.setsid()\n"
            "while True:\n"
            "    open('tick', 'w').write(str(time.time()))\n",
            timeout=1,
        )
        self.assertFalse(valid)
        self.assertIn("TimeoutError", err)
        self.assertLess(time.monotonic() - start, 10)
        self.assert_no_more_writes()

    def test_background_process_does_not_outlive_run(self):
        _, valid, err = self.run_code(
            "import os, time\n"
            "if os.fork() == 0:\n"
            "    os.setsid()\n"
            "    os.closerange(0, 3)\n"
            "    while True:\n"
            "        open('tick', 'w').write(str(time.time()))\n"
            "time.sleep(0.5)\n"
        )
        self.assertTrue(valid, err)
        self.assert_no_more_writes()

    def assert_no_more_writes(self):
        tick = self.workdir / "tick"
        before = tick.stat().st_mtime_ns
        time.sleep(0.3)
        self.assertEqual(tick.stat().st_mtime_ns, before)

    def test_missing_workdir_uses_discarded_directory(self):
        out, valid, err = sandbox.run_sandboxed("import os\nprint(os.getcwd())", timeout=30)
        self.assertTrue(valid, err)
        self.assertFalse(os.path.exists(out.strip()))


if __name__ == "__main__":
    unittest.main()

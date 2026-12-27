"""Run untrusted, model-generated Python in a bubblewrap (Linux namespace) sandbox."""

import json
import os
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

DEFAULT_TIMEOUT = 60

_PACKAGE_DIR = Path(__file__).resolve().parents[1]
_SCRIPT_PATH = "/sandbox/generated_code.py"
_SYSTEM_DIRS = ("/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
_ETC_PATHS = ("/etc/ld.so.cache", "/etc/alternatives", "/etc/fonts", "/etc/localtime")


class SandboxUnavailableError(RuntimeError):
    """The sandbox could not be started, so no generated code was executed."""


def _library_dirs() -> List[str]:
    return [
        os.path.abspath(path)
        for path in sys.path
        if os.path.basename(path) in ("site-packages", "dist-packages")
        and os.path.isdir(path)
    ]


def _build_env() -> dict:
    # Only the insightbench package directory is mounted, not its parent.
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "MPLBACKEND": "Agg",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join([str(_PACKAGE_DIR.parent), *_library_dirs()]),
    }


def _build_argv(
    bwrap: str, script: str, workdir: str, read_only_paths: Iterable[str], status_fd: int
) -> List[str]:
    python = os.path.realpath(sys.executable)
    argv = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        # Once PID 1 exits the kernel kills everything else in the namespace, so
        # no background process can touch workdir after this command returns.
        "--as-pid-1",
        "--cap-drop", "ALL",
        "--json-status-fd", str(status_fd),
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--ro-bind", "/usr", "/usr",
    ]
    for path in _SYSTEM_DIRS:
        if os.path.islink(path):
            argv += ["--symlink", os.readlink(path), path]
        elif os.path.isdir(path):
            argv += ["--ro-bind", path, path]

    interpreter_dirs = [os.path.abspath(sys.base_prefix), str(Path(python).parents[1])]
    for path in dict.fromkeys(
        [*_ETC_PATHS, *interpreter_dirs, *_library_dirs(), str(_PACKAGE_DIR)]
    ):
        if path not in ("/", "/usr") and os.path.exists(path):
            argv += ["--ro-bind", path, path]

    argv += ["--bind", workdir, workdir]
    for path in read_only_paths:
        argv += ["--ro-bind", path, path]
    argv += ["--ro-bind", script, _SCRIPT_PATH, "--chdir", workdir]
    return argv + ["--", python, _SCRIPT_PATH]


def _read_status(fd: int) -> dict:
    """Read the bwrap status documents available so far."""
    data = b""
    while select.select([fd], [], [], 0)[0]:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        data += chunk
    status = {}
    for line in data.splitlines():
        try:
            status.update(json.loads(line))
        except ValueError:
            pass
    return status


def _remove_special_files(workdir: str) -> None:
    """Drop links and special files, which could redirect or hang the host's file access."""
    # Generated code may have made directories unlistable to hide links in them.
    os.chmod(workdir, 0o700)
    for root, dirs, files in os.walk(workdir):
        for name in dirs + files:
            path = os.path.join(root, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                os.chmod(path, 0o700)
            elif not stat.S_ISREG(mode):
                os.unlink(path)


def run_sandboxed(
    code: str,
    workdir: Optional[str] = None,
    read_only_paths: Iterable[Optional[str]] = (),
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[str, bool, str]:
    """Execute code and return (stdout, succeeded, error message).

    The code can write only to workdir (or a discarded directory if omitted) and
    a private /tmp. It can read the Python installation, the insightbench package
    and read_only_paths. It has no network, host environment or host processes.

    Raises SandboxUnavailableError rather than running the code unsandboxed.
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise SandboxUnavailableError(
            "Running model-generated code requires bubblewrap (Linux only). "
            "Install it with your package manager, e.g. `apt-get install bubblewrap`."
        )

    with tempfile.TemporaryDirectory(prefix="insightbench-sandbox-") as private_dir:
        if workdir is None:
            workdir = os.path.join(private_dir, "work")
            os.mkdir(workdir)
        workdir = os.path.abspath(workdir)
        script = os.path.join(private_dir, "generated_code.py")
        Path(script).write_text(code, encoding="utf-8", errors="replace")
        data_paths = [os.path.abspath(path) for path in read_only_paths if path]

        status_read, status_write = os.pipe()
        try:
            try:
                process = subprocess.Popen(
                    _build_argv(bwrap, script, workdir, data_paths, status_write),
                    env=_build_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    encoding="utf-8",
                    errors="replace",
                    pass_fds=(status_write,),
                )
            finally:
                os.close(status_write)

            timed_out = False
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                # Kill PID 1 of the sandbox, then let bwrap reap it, so that every
                # sandboxed process is gone before workdir is cleaned below.
                child_pid = _read_status(status_read).get("child-pid")
                try:
                    os.kill(child_pid or process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
            except BaseException:
                process.kill()
                process.wait()
                raise
            status = _read_status(status_read)
        finally:
            os.close(status_read)

        _remove_special_files(workdir)

    if timed_out:
        return stdout, False, f"TimeoutError: execution exceeded {timeout} seconds"
    if "exit-code" not in status:
        raise SandboxUnavailableError(
            f"bubblewrap could not start the sandbox: {stderr.strip()}"
        )
    if process.returncode != 0:
        return stdout, False, stderr or f"Process exited with code {process.returncode}"
    return stdout, True, ""

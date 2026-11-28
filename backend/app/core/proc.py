"""One bounded, killable subprocess runner shared by git and the scanners (SEC-03, SEC-10, FR-023).
Argument arrays only (never a shell), a time limit, an output cap, and the whole process group is killed on stop."""
import os
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class ProcResult:
    exit_code: int | None
    stdout: bytes
    timed_out: bool
    truncated: bool
    duration_ms: int
    cancelled: bool = False


def run_process(argv: list[str], *, timeout: float, env: dict, max_output: int, cwd: str | None = None,
                cancel: Callable[[], bool] | None = None, cancel_poll: float = 0.5) -> ProcResult:
    start = last = time.monotonic()
    timed_out = truncated = cancelled = False
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                cwd=cwd, env=env, shell=False, start_new_session=True)
        while proc.poll() is None:
            now = time.monotonic()
            if now - start > timeout:
                timed_out = True
                break
            if os.fstat(out.fileno()).st_size > max_output:
                truncated = True
                break
            if cancel is not None and now - last >= cancel_poll:
                last = now
                if cancel():
                    cancelled = True
                    break
            time.sleep(0.05)
        if timed_out or truncated or cancelled:
            try:
                os.killpg(proc.pid, signal.SIGKILL)  # the whole group, including children
            except ProcessLookupError:
                pass
        proc.wait()
        size = os.fstat(out.fileno()).st_size
        truncated = truncated or size > max_output
        out.seek(0)
        data = out.read(max_output)
    stopped = timed_out or truncated or cancelled
    return ProcResult(None if stopped else proc.returncode, data, timed_out, truncated,
                      int((time.monotonic() - start) * 1000), cancelled)

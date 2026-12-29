"""A time limit must also stop a spawned solver that holds the output pipe."""

import os
import subprocess
import sys
from time import monotonic

import pytest

from claasp.drivers.solvers.minizinc import _run_process


@pytest.mark.skipif(os.name != "posix", reason="process-group cleanup is POSIX-specific")
def test_timeout_stops_solver_descendants_and_keeps_complete_partial_output():
    script = (
        "import subprocess,sys,time\n"
        'subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"])\n'
        "print('{\"candidate\": 1}\\n----------',flush=True)\n"
        "time.sleep(30)\n"
    )
    started = monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as error:
        _run_process([sys.executable, "-c", script], timeout=2)
    assert monotonic() - started < 10
    output: str | bytes | None = error.value.stdout
    if isinstance(output, bytes):
        output = output.decode()
    assert output is not None
    assert '{"candidate": 1}\n----------' in output


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    waited = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return bool(waited.stdout.strip()) and not waited.stdout.strip().startswith("Z")


@pytest.mark.skipif(os.name != "posix", reason="process-group cleanup is POSIX-specific")
def test_timeout_stops_a_backend_started_in_its_own_process_group():
    """MiniZinc starts backends such as fzn-gecode in a separate process group."""
    script = (
        "import subprocess,sys,time\n"
        "backend = subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],"
        " start_new_session=True)\n"
        "print(backend.pid, flush=True)\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired) as error:
        _run_process([sys.executable, "-c", script], timeout=2)
    output: str | bytes | None = error.value.stdout
    if isinstance(output, bytes):
        output = output.decode()
    assert output is not None
    backend = int(output.split()[0])
    deadline = monotonic() + 5
    while _alive(backend) and monotonic() < deadline:
        pass
    assert not _alive(backend)

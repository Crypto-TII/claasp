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


def test_descendants_walk_the_process_tree_and_tolerate_ps_failures(monkeypatch):
    from claasp.drivers.solvers import minizinc

    listing = " 10 1\n 11 10\n 12 11\n header line\n 13 2\n"
    monkeypatch.setattr(
        minizinc.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, listing, ""),
    )
    assert minizinc._descendants(10) == (11, 12)

    def broken(*args, **kwargs):
        raise OSError("no ps")

    monkeypatch.setattr(minizinc.subprocess, "run", broken)
    assert minizinc._descendants(10) == ()


class _FakeProcess:
    pid = 10

    def __init__(self):
        self.killed = False

    def kill(self):
        self.killed = True


def test_stop_process_tree_ignores_vanished_processes_and_uses_kill_off_posix(monkeypatch):
    from claasp.drivers.solvers import minizinc

    signalled = []

    def vanished(pid, sig):
        signalled.append(pid)
        raise ProcessLookupError(pid)

    monkeypatch.setattr(minizinc, "_descendants", lambda pid: (11,))
    monkeypatch.setattr(minizinc.os, "killpg", vanished, raising=False)
    monkeypatch.setattr(minizinc.os, "kill", vanished)
    minizinc._stop_process_tree(_FakeProcess())
    assert signalled == [10, 10, 11, 11]

    monkeypatch.setattr(minizinc.os, "name", "nt")
    process = _FakeProcess()
    minizinc._stop_process_tree(process)
    assert process.killed


@pytest.mark.skipif(os.name != "posix", reason="process-group cleanup is POSIX-specific")
def test_an_interrupted_solve_stops_the_solver(monkeypatch):
    from claasp.drivers.solvers import minizinc

    original = subprocess.Popen.communicate
    calls = []

    def interrupted(self, *args, **kwargs):
        calls.append(self.pid)
        if len(calls) == 1:
            raise KeyboardInterrupt
        return original(self, *args, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "communicate", interrupted)
    with pytest.raises(KeyboardInterrupt):
        minizinc._run_process([sys.executable, "-c", "import time;time.sleep(30)"], timeout=20)
    assert calls.count(calls[0]) == 2
    assert not _alive(calls[0])

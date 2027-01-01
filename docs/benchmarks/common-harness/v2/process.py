"""Finite pinned process groups, bounded output, deadline even without a complete JSON line."""

import contextlib
import os
import selectors
import signal
import subprocess
import time
from pathlib import Path

from bridge import Diagnostics, limit
from integrity import COMMON  # imports common modules from verified local source


def capture(argv, cpu, timeout, *, stdout_limit=1 << 20, cwd=None, env=None):
    """One-shot entry with no stdin. A status other than 'ok' never supplies usable data."""
    proc = subprocess.Popen(  # noqa: S603 - explicit local argv, no shell
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        start_new_session=True,
        preexec_fn=lambda: limit(cpu),
    )
    diag, output = Diagnostics(), bytearray()
    status, rc = "ok", None
    end = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as sel:
            for f in (proc.stdout, proc.stderr):
                os.set_blocking(f.fileno(), False)
                sel.register(f, selectors.EVENT_READ)
            while sel.get_map():
                remain = end - time.monotonic()
                if remain <= 0:
                    raise TimeoutError
                for key, _ in sel.select(remain):
                    piece = os.read(key.fd, 65536)
                    if not piece:
                        sel.unregister(key.fileobj)
                    elif key.fileobj is proc.stderr:
                        diag.feed(piece)
                    else:
                        if len(piece) + len(output) > stdout_limit:
                            raise OverflowError
                        output.extend(piece)
        rc = proc.wait(timeout=max(0.001, end - time.monotonic()))
        if rc:
            status = "nonzero-exit"
        elif diag.size:
            status = "stderr-output"
    except (TimeoutError, subprocess.TimeoutExpired):
        status = "timeout"
    except OverflowError:
        status = "output-budget"
    finally:
        # Reap even a still-running grandchild that closed its streams before the leader exited.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        proc.stdout.close()
        proc.stderr.close()
    return {"status": status, "exit": rc, "stderr": diag.result()}, (
        bytes(output) if status == "ok" else None
    )


def memory(pid="self"):
    """Linux post-exec process residency; not inherited RUSAGE_SELF ru_maxrss."""
    vals = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("VmRSS", "VmHWM"):
            size, unit = value.split()
            if unit != "kB":
                raise ValueError("unknown /proc status units")
            vals[name] = int(size)
    if not 0 < vals["VmRSS"] <= vals["VmHWM"]:
        raise ValueError("invalid resident high-water sample")
    return vals


@contextlib.contextmanager
def role(py, script, cpu, home, diagnostics, io, args=()):
    home.mkdir()
    entry = (
        "import sys,runpy;from pathlib import Path;p=sys.argv.pop(1);sys.argv[0]=p;"
        "sys.path.insert(0,str(Path(p).parent));runpy.run_path(p,run_name='__main__')"
    )
    proc = subprocess.Popen(  # noqa: S603 - explicit local argv, no shell
        [py, "-I", "-B", "-u", "-c", entry, COMMON / script, *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
        cwd=home,
        env={"HOME": str(home), "TMPDIR": str(home), "PATH": os.defpath, "LANG": "C.UTF-8"},
        preexec_fn=lambda: limit(cpu),
    )
    io.register(proc)
    try:
        yield proc
    finally:
        # Kill an unfinished group, including fixture children, before closing/draining pipes.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        diagnostics[script] = io.finish(proc)

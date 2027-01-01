"""Small deterministic wire boundary for trusted local programs (POSIX)."""
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time

LIMIT = 2 << 20


def need(value, message):
    if not value:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def parse(data):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "duplicate JSON key")
        return result
    need(len(data) <= LIMIT, "JSON exceeds size limit")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    encode(value)  # rejects NaN, infinity, including overflowing exponents
    return value


def read(path):
    with Path(path).open("rb") as stream:
        return parse(stream.read(LIMIT + 1))


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def filehash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def protocol(argv, payload, timeout=25):
    """Bound both output streams and kill remaining same-group descendants."""
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "SYSTEMROOT") if k in os.environ}
    with tempfile.TemporaryFile() as infile, tempfile.TemporaryDirectory() as wd:
        infile.write(encode(payload))
        infile.seek(0)
        with subprocess.Popen(argv, stdin=infile, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env, cwd=wd, start_new_session=True) as proc:
            try:
                end = time.monotonic() + timeout
                buf = {proc.stdout: bytearray(), proc.stderr: bytearray()}
                with selectors.DefaultSelector() as sel:
                    for stream in buf:
                        sel.register(stream, selectors.EVENT_READ)
                    while sel.get_map():
                        remaining = end - time.monotonic()
                        need(remaining > 0, "participant timed out")
                        for key, _ in sel.select(remaining):
                            part = os.read(key.fd, 65536)
                            if not part:
                                sel.unregister(key.fileobj)
                            buf[key.fileobj].extend(part)
                            need(len(buf[key.fileobj]) <= LIMIT, "participant output limit")
                need(proc.wait(max(0, end-time.monotonic())) == 0, "participant exited unsuccessfully")
                return parse(bytes(buf[proc.stdout]))
            except subprocess.TimeoutExpired as exc:
                raise ValueError("participant timed out") from exc
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

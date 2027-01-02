"""Small deterministic wire boundary for trusted local programs (POSIX)."""
import hashlib
import json
import os
import re
import selectors
import signal
import subprocess
import tempfile
import time
from pathlib import Path

LIMIT = 2 << 20
_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT")


def need(value, message):
    if not value:
        raise ValueError(message)


def _check_limit(limit: int) -> int:
    need(type(limit) is int and limit > 0, "size limit must be a positive integer")
    return limit


def _build_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
    if extra_env is not None:
        need(isinstance(extra_env, dict), "extra_env must be a dict")
        for key, value in extra_env.items():
            need(isinstance(key, str) and key and "\x00" not in key and "=" not in key,
                 "invalid extra_env key")
            need(isinstance(value, str) and "\x00" not in value,
                 "invalid extra_env value")
            need(key != "PATH" or value != "", "invalid extra_env value")
            env[key] = value
    return env


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def parse(data, limit: int = LIMIT):
    _check_limit(limit)

    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "duplicate JSON key")
        return result

    need(len(data) <= limit, "JSON exceeds size limit")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    encode(value)  # rejects NaN, infinity, including overflowing exponents
    return value


def parse_strict_json(data: bytes | str, limit: int = LIMIT):
    """Parse strict UTF-8 JSON (bytes or str), rejecting duplicate keys and NaN/Infinity."""
    if isinstance(data, str):
        raw = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        raise ValueError("JSON input must be bytes or str")  # noqa: TRY004
    return parse(raw, limit=limit)


def read(path, limit: int = LIMIT):
    _check_limit(limit)
    with Path(path).open("rb") as stream:
        return parse(stream.read(limit + 1), limit=limit)


def write(path, value, limit: int = LIMIT):
    _check_limit(limit)
    data = encode(value)
    need(len(data) <= limit, "JSON exceeds size limit")
    with Path(path).open("xb") as stream:
        stream.write(data)
    return data


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def filehash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run_process(argv, stdin_bytes: bytes = b"", timeout=25, limit: int = LIMIT,
                extra_env: dict[str, str] | None = None):
    """Bound both output streams, isolate env, and kill remaining same-group descendants."""
    _check_limit(limit)
    env = _build_env(extra_env)
    with tempfile.TemporaryFile() as infile, tempfile.TemporaryDirectory() as wd:
        if stdin_bytes:
            infile.write(stdin_bytes)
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
                            need(len(buf[key.fileobj]) <= limit, "participant output limit")
                code = proc.wait(max(0, end - time.monotonic()))
                return code, bytes(buf[proc.stdout]), bytes(buf[proc.stderr])
            except subprocess.TimeoutExpired as exc:
                raise ValueError("participant timed out") from exc
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def detect_cli_version(argv: list[str], pattern: str, timeout: float = 25) -> str:
    """Run a CLI version command, require exit 0, and extract (?P<version>...) from stdout+stderr."""
    need(isinstance(argv, list) and bool(argv), "argv must be a non-empty list")
    need(all(isinstance(arg, str) and bool(arg) and "\x00" not in arg for arg in argv),
         "argv entries must be non-empty strings without NUL")
    need(not argv[0].startswith("-"), "executable path must not start with '-'")
    need(isinstance(pattern, str) and bool(pattern), "version pattern must be a non-empty string")
    compiled = re.compile(pattern)
    need("version" in compiled.groupindex, "version pattern must define (?P<version>...) group")
    code, stdout, stderr = run_process(argv, timeout=timeout)
    need(code == 0, f"version command exited with status {code}")
    combined = stdout.decode("utf-8", errors="replace") + "\n" + stderr.decode("utf-8", errors="replace")
    match = compiled.search(combined)
    need(match is not None, "version output did not match pattern")
    version = match.group("version").strip()
    need(bool(version), "matched version string is empty")
    return version


def protocol(argv, payload, timeout=25, limit: int = LIMIT,
             extra_env: dict[str, str] | None = None):
    """Bound both output streams and kill remaining same-group descendants."""
    code, stdout, stderr = run_process(
        argv,
        stdin_bytes=encode(payload),
        timeout=timeout,
        limit=limit,
        extra_env=extra_env,
    )
    need(code == 0, "participant exited unsuccessfully")
    need(not stderr, "participant emitted unexpected stderr")
    return parse(stdout, limit=limit)

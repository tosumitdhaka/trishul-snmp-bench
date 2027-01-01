"""Content-addressed artifact store for large benchmark payloads."""
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

from .common import need

DEFAULT_MAX_BYTES = 64 << 20
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CHUNK_SIZE = 65536


def _check_max_bytes(max_bytes: int) -> int:
    need(type(max_bytes) is int and max_bytes > 0, "max_bytes must be a positive integer")
    return max_bytes


def safe_artifact_name(name: str) -> str:
    """Validate and return a flat, safe artifact filename."""
    need(isinstance(name, str) and name != "", "artifact name must be a non-empty string")
    need("\x00" not in name, "artifact name contains NUL byte")
    need("/" not in name and "\\" not in name, "artifact name must not contain path separators")
    need(name != "." and ".." not in name, "artifact name must not contain traversal segments")
    need(_SAFE_NAME.fullmatch(name) is not None, "artifact name contains disallowed characters")
    return name


def put_artifact(directory: Path, name: str, data: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    """Write an in-memory artifact exclusively and return its content-addressed record."""
    safe_name = safe_artifact_name(name)
    _check_max_bytes(max_bytes)
    need(isinstance(data, (bytes, bytearray)), "artifact data must be bytes")
    need(len(data) <= max_bytes, "artifact exceeds max_bytes limit")

    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / safe_name
    raw = bytes(data)
    with target.open("xb") as stream:
        stream.write(raw)
    return {
        "name": safe_name,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def put_artifact_file(directory: Path, name: str, source: Path,
                      max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    """Stream-copy a regular non-symlink file atomically and return its record."""
    safe_name = safe_artifact_name(name)
    _check_max_bytes(max_bytes)

    src = Path(source)
    need(not src.is_symlink(), "artifact source must not be a symlink")
    src_stat = os.lstat(src)
    need(stat.S_ISREG(src_stat.st_mode), "artifact source must be a regular file")
    need(src_stat.st_size <= max_bytes, "artifact exceeds max_bytes limit")

    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / safe_name
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"artifact already exists: {safe_name}")

    fd, tmp_name = tempfile.mkstemp(prefix=f".{safe_name}.", dir=out_dir)
    tmp_path = Path(tmp_name)
    try:
        total = 0
        with os.fdopen(fd, "w+b") as dst_stream, src.open("rb") as src_stream:
            while True:
                chunk = src_stream.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                need(total <= max_bytes, "artifact exceeds max_bytes limit")
                dst_stream.write(chunk)
            dst_stream.flush()
            dst_stream.seek(0)
            digest_hex = hashlib.file_digest(dst_stream, "sha256").hexdigest()
        os.link(tmp_path, target)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {
        "name": safe_name,
        "bytes": total,
        "sha256": digest_hex,
    }


def verify_artifact(directory: Path, record: dict) -> bool:
    """Verify artifact name, regular non-symlink file, byte length, and SHA-256 digest."""
    if not isinstance(record, dict):
        return False
    name = record.get("name")
    size = record.get("bytes")
    expected_sha256 = record.get("sha256")
    if type(size) is not int or size < 0:
        return False
    if not isinstance(expected_sha256, str) or _HEX_SHA256.fullmatch(expected_sha256) is None:
        return False
    try:
        safe_name = safe_artifact_name(name)
    except ValueError:
        return False

    target = Path(directory) / safe_name
    try:
        st = os.lstat(target)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if st.st_size != size:
        return False
    try:
        with target.open("rb") as stream:
            actual_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return False
    return actual_sha256 == expected_sha256

"""Per-process post-exec peak RSS helpers (VmHWM on Linux with labeled fallback)."""
import sys
from pathlib import Path

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX fallback
    resource = None

_VM_KEYS = ("VmHWM", "VmRSS", "VmPeak")


def parse_proc_status(text: str) -> dict[str, int]:
    """Parse KiB memory fields (VmHWM, VmRSS, VmPeak) from /proc/<pid>/status text."""
    result: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        if key not in _VM_KEYS:
            continue
        parts = rest.strip().split()
        if not parts:
            continue
        try:
            kib = int(parts[0])
        except ValueError:
            continue
        if kib >= 0:
            result[key] = kib
    return result


def read_process_memory(pid: int | str = "self") -> dict[str, int] | None:
    """Return parsed /proc/<pid>/status memory fields in KiB, or None when unavailable."""
    status_path = Path(f"/proc/{pid}/status")
    try:
        text = status_path.read_text(encoding="utf-8")
    except OSError:
        return None
    parsed = parse_proc_status(text)
    return parsed or None


def read_vmhwm_bytes(pid: int | str = "self") -> int | None:
    """Return post-exec peak RSS (VmHWM) in bytes from /proc/<pid>/status, or None."""
    mem = read_process_memory(pid)
    if not mem or "VmHWM" not in mem:
        return None
    return mem["VmHWM"] * 1024


def read_rusage_children_peak_bytes() -> int | None:
    """Return monotonic RUSAGE_CHILDREN ru_maxrss in bytes (fallback only)."""
    if resource is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        return None
    raw = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return raw if sys.platform == "darwin" else raw * 1024


def measure_child_peak_rss_bytes(pid: int | None = None) -> dict[str, int | str | None]:
    """Return per-child VmHWM bytes when readable, otherwise labeled RUSAGE_CHILDREN fallback."""
    if pid is not None and type(pid) is int and pid > 0:
        vmhwm = read_vmhwm_bytes(pid)
        if vmhwm is not None:
            return {"bytes": vmhwm, "source": "proc-vmhwm"}
    fallback = read_rusage_children_peak_bytes()
    if fallback is not None:
        return {"bytes": fallback, "source": "rusage-children-fallback"}
    return {"bytes": None, "source": "unavailable"}

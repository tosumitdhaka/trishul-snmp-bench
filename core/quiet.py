"""Quiet-host CPU steal/load audit and bounded UDP queue quiet audit (always outside timing)."""
import os
import select
import time
from pathlib import Path

MS = 25
LIMIT = 16
DEFAULT_MAX_STEAL_FRACTION = 0.05


def observe(receive, clock=time.monotonic):
    """Observe a bounded quiet window for late/extra datagrams."""
    until = clock() + MS / 1000
    n = 0
    while n < LIMIT:
        remain = until - clock()
        if remain <= 0 or not receive(remain):
            break
        n += 1
    return {"window_ms": MS, "extra": n, "limited": n == LIMIT}


def check(r):
    """Verify a quiet-window observation recorded zero extra datagrams."""
    if r != {"window_ms": MS, "extra": 0, "limited": False} or type(r["extra"]) is not int:
        raise ValueError("late/extra fixture datagrams")
    return r


def socket_quiet(sock):
    """Drain any late/extra datagrams on a UDP socket during a bounded quiet window."""
    def receive(remain):
        if not select.select([sock], [], [], remain)[0]:
            return False
        sock.recvfrom(65535)
        return True

    return observe(receive)


def parse_proc_stat_cpu(text: str) -> tuple[int, int] | None:
    """Parse aggregate (steal_ticks, total_ticks) from /proc/stat text."""
    for line in text.splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            if len(parts) < 4:
                return None
            try:
                ticks = [int(p) for p in parts]
            except ValueError:
                return None
            if any(t < 0 for t in ticks):
                return None
            total = sum(ticks)
            steal = ticks[7] if len(ticks) >= 8 else 0
            return (steal, total)
    return None


def read_cpu_steal_ticks(stat_path: str | Path = "/proc/stat") -> tuple[int, int] | None:
    """Read aggregate (steal_ticks, total_ticks) from /proc/stat, or None on non-Linux hosts."""
    try:
        text = Path(stat_path).read_text(encoding="utf-8")
    except OSError:
        return None
    return parse_proc_stat_cpu(text)


def read_load_average() -> tuple[float, float, float] | None:
    """Return OS 1/5/15-minute load averages, or None if unavailable."""
    try:
        return os.getloadavg()
    except (AttributeError, OSError):
        return None


def evaluate_host_quiet(
    before: tuple[int, int] | None,
    after: tuple[int, int] | None,
    max_steal_fraction: float = DEFAULT_MAX_STEAL_FRACTION,
) -> dict:
    """Evaluate CPU steal fraction between two /proc/stat snapshots."""
    if before is None or after is None:
        return {
            "available": False,
            "quiet": True,
            "steal_fraction": None,
            "max_steal_fraction": max_steal_fraction,
            "load_avg": read_load_average(),
        }
    steal_delta = after[0] - before[0]
    total_delta = after[1] - before[1]
    if total_delta <= 0 or steal_delta < 0:
        return {
            "available": False,
            "quiet": True,
            "steal_fraction": None,
            "max_steal_fraction": max_steal_fraction,
            "load_avg": read_load_average(),
        }
    steal_fraction = round(steal_delta / total_delta, 6)
    return {
        "available": True,
        "quiet": steal_fraction <= max_steal_fraction,
        "steal_fraction": steal_fraction,
        "max_steal_fraction": max_steal_fraction,
        "load_avg": read_load_average(),
    }


def read_psi_cpu(psi_path: str | Path = "/proc/pressure/cpu") -> dict | None:
    """Read Linux CPU PSI some/full avg10 percentages, or None if unavailable."""
    try:
        text = Path(psi_path).read_text(encoding="utf-8")
    except OSError:
        return None
    out: dict[str, float] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("some", "full"):
            continue
        for token in parts[1:]:
            if token.startswith("avg10="):
                try:
                    out[parts[0]] = float(token.split("=", 1)[1])
                except ValueError:
                    return None
    return out if out else None


def collect_host_telemetry(
    before: tuple[int, int] | None,
    after: tuple[int, int] | None,
    *,
    max_steal_fraction: float = 0.02,
    max_psi_some_pct: float = 10.0,
    max_psi_full_pct: float = 2.0,
    control_mechanism: str = "rlimit_as+sched_setaffinity",
) -> dict:
    """Collect honest host noise & control-mechanism telemetry outside timed windows."""
    base = evaluate_host_quiet(before, after, max_steal_fraction=max_steal_fraction)
    psi = read_psi_cpu()
    psi_ok = not (
        psi is not None
        and (psi.get("some", 0.0) > max_psi_some_pct or psi.get("full", 0.0) > max_psi_full_pct)
    )
    load_avg = list(base["load_avg"]) if base.get("load_avg") is not None else None
    return {
        **base,
        "load_avg": load_avg,
        "psi_cpu": psi,
        "quiet": bool(base["quiet"] and psi_ok),
        "control_mechanism": control_mechanism,
    }

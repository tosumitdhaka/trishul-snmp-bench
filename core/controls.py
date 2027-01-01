"""Per-process controls. No cgroup, percentile, or core-exclusivity attestation."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import time

try:
    import resource
except ImportError:  # Functional checks remain usable elsewhere.
    resource = None

GIB = 1 << 30


def policy_mode(policy):
    if not isinstance(policy, dict):
        raise ValueError("control policy must be an object")
    mode = policy.get("mode")
    if mode == "functional" and set(policy) == {"mode"}:
        return mode
    if (mode == "controlled" and set(policy) == {"mode", "cpu"}
            and type(policy["cpu"]) is int and policy["cpu"] >= 0):
        return mode
    raise ValueError("expected functional or controlled with one nonnegative CPU id")


def _reading():
    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None
    limits = None
    if resource is not None and hasattr(resource, "RLIMIT_AS"):
        limits = [None if v == resource.RLIM_INFINITY else v
                  for v in resource.getrlimit(resource.RLIMIT_AS)]
    return {"pid": os.getpid(), "affinity": affinity, "as_limit_bytes": limits}


def _pin(policy, *, participant=False):
    cpu = policy["cpu"]
    if (not hasattr(os, "sched_setaffinity") or resource is None
            or not hasattr(resource, "RLIMIT_AS")):
        raise ValueError("affinity/RLIMIT_AS unsupported")
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    if cpu not in os.sched_getaffinity(0):
        raise ValueError("requested CPU is not currently allowed")
    if any(n != resource.RLIM_INFINITY and n < GIB for n in (soft, hard)):
        raise ValueError("pre-existing address-space limit tighter than 1 GiB")
    os.sched_setaffinity(0, {cpu})
    resource.setrlimit(resource.RLIMIT_AS, (GIB, GIB if participant else hard))


def _cpu_children():
    if resource is None:
        return None
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((r.ru_utime + r.ru_stime) * 1e9)


def _hwm(who):
    if resource is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        return None
    n = resource.getrusage(getattr(resource, who)).ru_maxrss
    return n if sys.platform == "darwin" else n * 1024


class _Slot:
    def __init__(self, policy):
        self.policy = dict(policy)
        self.before = _reading()
        self.wall = time.perf_counter_ns()
        self.cpu = time.process_time_ns()
        self.kids = _cpu_children()
        self.phases = []

    def mark(self, boundary):
        next_name = ("fixture_ready", "participant_returned")
        if len(self.phases) >= 2 or boundary != next_name[len(self.phases)]:
            raise ValueError("unexpected phase boundary")
        self.phases.append(time.perf_counter_ns())

    def metrics(self):
        kids = _cpu_children()
        end = time.perf_counter_ns()
        phases = None
        if len(self.phases) == 2:
            start, stop = self.phases
            phases = {"fixture_setup": start - self.wall, "whole_participant_invocation": stop - start,
                      "finish_and_teardown": end - stop}
        return {
            "scope": "fixture-setup+participant-process+fixture-teardown",
            "wall_ns": end - self.wall, "phase_wall_ns": phases,
            "controller_cpu_ns": time.process_time_ns() - self.cpu,
            "waited_children_cpu_ns": None if kids is None else kids - self.kids,
            "controller_lifetime_peak_rss_bytes": _hwm("RUSAGE_SELF"),
            "waited_child_lifetime_max_peak_rss_bytes": _hwm("RUSAGE_CHILDREN"),
        }

    def observations(self, paths):
        if len(paths) != 1:
            raise ValueError("expected one participant role observation")
        with Path(paths[0]).open(encoding="utf-8") as source:
            payload = source.read(65537)
        if len(payload) > 65536:
            raise ValueError("oversize control observation")
        result = {"fixture_host_start": self.before, "fixture_host_end": _reading(),
                  "participant_pre_exec": json.loads(payload), "process_tree_cap": "not-verified"}
        validate_controls(result, self.policy)
        return result


@contextmanager
def slot(policy):
    mode = policy_mode(policy)
    if mode == "functional":
        yield _Slot(policy)
        return
    if not hasattr(os, "sched_setaffinity") or resource is None or not hasattr(resource, "RLIMIT_AS"):
        raise ValueError("controlled mode unavailable on this host")
    cpus = os.sched_getaffinity(0)
    limits = resource.getrlimit(resource.RLIMIT_AS)
    try:
        _pin(policy)
        yield _Slot(policy)
    finally:
        resource.setrlimit(resource.RLIMIT_AS, limits)
        os.sched_setaffinity(0, cpus)


def wrap(argv, policy, observation_path):
    """Wrap just the target launch. Use with subprocess shell=False and private output."""
    policy_mode(policy)
    if not argv or not all(isinstance(v, str) and v for v in argv):
        raise ValueError("expected application argv")
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve()), json.dumps(policy),
            str(Path(observation_path).absolute()), *argv]


def _nonnegative(value):
    return type(value) is int and value >= 0


def validate_controls(obs, policy):
    mode = policy_mode(policy)
    roles = ("fixture_host_start", "fixture_host_end", "participant_pre_exec")
    if not isinstance(obs, dict) or set(obs) != {*roles, "process_tree_cap"} or obs["process_tree_cap"] != "not-verified":
        raise ValueError("invalid control evidence or unsupported aggregate claim")
    for role in roles:
        row = obs[role]
        if not isinstance(row, dict) or set(row) != {"pid", "affinity", "as_limit_bytes"}:
            raise ValueError("missing role observation")
        pid, cpus, limits = row["pid"], row["affinity"], row["as_limit_bytes"]
        if not _nonnegative(pid) or not pid:
            raise ValueError("invalid role pid")
        if cpus is not None and (not isinstance(cpus, list) or not cpus
                                  or not all(_nonnegative(c) for c in cpus)
                                  or cpus != sorted(set(cpus))):
            raise ValueError("invalid observed affinity")
        if limits is not None and (not isinstance(limits, list) or len(limits) != 2
                                  or not all(n is None or _nonnegative(n) for n in limits)
                                  or (limits[1] is not None and (limits[0] is None or limits[0] > limits[1]))):
            raise ValueError("invalid observed RLIMIT_AS")
        if mode == "controlled" and (cpus != [policy["cpu"]] or not limits or limits[0] != GIB
                                     or (role == roles[2] and limits[1] != GIB)):
            raise ValueError("per-process controls not observed")
    if obs[roles[0]]["pid"] != obs[roles[1]]["pid"] or obs[roles[0]]["pid"] == obs[roles[2]]["pid"]:
        raise ValueError("invalid fixture/participant process roles")


if __name__ == "__main__":
    # Pin hard address-space limit inside the disposable process, not in the caller.
    policy = json.loads(sys.argv[1])
    if policy_mode(policy) == "controlled":
        _pin(policy, participant=True)
    with open(sys.argv[2], "x", encoding="utf-8") as f:
        json.dump(_reading(), f)
    os.execv(sys.argv[3], sys.argv[3:])

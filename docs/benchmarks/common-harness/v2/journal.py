"""A write-once directory journal: at most ONE bounded slot is in RAM. No silent retries."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

MAX_SLOT = 8 << 20
MAX_SLOTS = 4096


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path, data):
    """Publish fully written bytes atomically; never replace a destination, even in a race."""
    require(len(data) <= MAX_SLOT, "slot byte budget")
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".part-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.link(name, path)
        sync_dir(path.parent)
    finally:
        os.unlink(name)


def read(path):
    with path.open("rb") as src:
        data = src.read(MAX_SLOT + 1)
    require(len(data) <= MAX_SLOT and data.endswith(b"\n"), "oversize/partial record")
    return data


class Journal:
    def __init__(self, path, plan, *, create):
        self.path = Path(path)
        self.plan = plan
        slots = plan["slots"]
        require(0 < len(slots) <= MAX_SLOTS and len(encode(plan)) <= 1 << 20, "plan limit")
        self.n = len(slots)
        if create:
            self.path.mkdir()  # existing directory, even empty, is not a new attempt
            put(self.path / "plan.json", encode(plan))
            sync_dir(self.path.parent)
        require(read(self.path / "plan.json") == encode(plan), "unexpected schedule/identity")

    def file(self, i, ext):
        require(type(i) is int and 0 <= i < self.n, "slot index")
        return self.path / f"slot-{i:04d}.{ext}"

    def start(self, i):
        if i:
            require(self.file(i - 1, "json").is_file(), "previous slot not settled")
        put(self.file(i, "start"), encode(self.plan["slots"][i]))

    def finish(self, i, status, payload):
        require(status in ("ok", "failed", "unsupported"), "result status")
        slot = self.plan["slots"][i]
        require(read(self.file(i, "start")) == encode(slot), "start identity")
        put(self.file(i, "json"), encode({"slot": slot, "status": status, "payload": payload}))

    def scan(self, check=None):
        """Strict records; absent and interrupted slots are explicit results, not successes."""
        sums, states, broken = [], [], False
        for i, slot in enumerate(self.plan["slots"]):
            begun, done = self.file(i, "start"), self.file(i, "json")
            if not begun.exists():
                require(not done.exists(), "result without start")
                states.append("unstarted")
                broken = True
                continue
            require(not broken and read(begun) == encode(slot), "out of order start")
            if not done.exists():
                states.append("interrupted")
                broken = True
                continue
            data = read(done)
            record = json.loads(data)
            require(
                set(record) == {"slot", "status", "payload"} and record["slot"] == slot,
                "wrong slot record",
            )
            require(record["status"] in ("ok", "failed", "unsupported"), "bad status")
            if check:
                check(slot, record)
            states.append(record["status"])
            sums.append(hashlib.sha256(data).hexdigest())
        # Reject unknown slot files rather than reporting them as successful extras.
        known = {self.file(i, ext).name for i in range(self.n) for ext in ("start", "json")}
        require(all(x.name in known for x in self.path.glob("slot-*")), "unexpected slot")
        return {
            "schema": "neutral-journal/2",
            "plan_sha256": hashlib.sha256(encode(self.plan)).hexdigest(),
            "states": states,
            "record_sha256": sums,
        }

    def seal(self, check):
        result = self.scan(check)
        require(not set(result["states"]) & {"unstarted", "interrupted"}, "incomplete journal")
        put(self.path / "complete.json", encode(result))
        return result

    def verify(self, check):
        result = self.scan(check)
        require(read(self.path / "complete.json") == encode(result), "wrong/missing completion")
        return result

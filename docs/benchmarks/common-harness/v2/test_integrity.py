# ruff: noqa: PT009, PT027  # portable stdlib unittest suite
import asyncio
import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path

from integrity import capacity, nested
from journal import Journal
from owned import timed
from process import capture, memory


class Integrity(unittest.TestCase):
    def setUp(self):
        self.job = {
            "window_ns": [0, 130],
            "cells": [
                {
                    "batch": {"ns": [100, 50]},
                    "case": "async32x20",
                    "samples": [
                        {"slot": k * 20 + j, "ns": [30, 25]} for k in range(2) for j in range(2)
                    ],
                },
                {"batch": None, "samples": [{"ns": [20, 29]}]},
            ],
        }

    def test_only_disjoint(self):
        self.assertEqual(nested(self.job), 1)  # concurrent sum CPU=100, batch CPU=50
        self.job["cells"][0]["batch"]["ns"][1] = 150  # no naive CPU <= wall rule
        self.assertEqual(nested(self.job), 1)

    def test_containment(self):
        for pair, msg in (
            ([140000, 50], "containing job"),
            ([120, 50], "disjoint"),
            ([100, 1], "call CPU"),
            ([100, 49], "serial-chain CPU"),
        ):
            job = copy.deepcopy(self.job)
            job["cells"][0]["batch"]["ns"] = pair
            with self.subTest(pair=pair), self.assertRaisesRegex(ValueError, msg):
                nested(job)

    def test_capacity(self):
        capacity({"cells": 36, "admitted": 984, "valid": 984})
        with self.assertRaisesRegex(ValueError, "functional capacity"):
            capacity({"cells": 36, "admitted": 984, "valid": 982})

    def test_journal_partial_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            j = Journal(Path(d) / "run", {"slots": ["a", "b", "c"]}, create=True)
            j.start(0)
            j.finish(0, "failed", {"reason": "timeout"})
            j.start(1)
            self.assertEqual(j.scan()["states"], ["failed", "interrupted", "unstarted"])
            with self.assertRaisesRegex(ValueError, "incomplete"):
                j.seal(None)
            with self.assertRaises(FileExistsError):
                j.finish(0, "ok", {})
            j.finish(1, "ok", {})
            j.start(2)
            j.finish(2, "unsupported", {})
            self.assertEqual(j.seal(None), j.verify(None))
            j.file(1, "json").write_bytes(b'{"slot"')
            with self.assertRaisesRegex(ValueError, "partial"):
                j.verify(None)

    def test_owned(self):
        events = []

        def clock():
            events.append("clock")
            return len(events), len(events)

        async def call():
            events.append("call")
            return [1, 2]

        def lazy(values):
            for v in values:
                events.append(f"row{v}")
                yield ((1, 3, 6, v), "INTEGER", v)

        answer = asyncio.run(timed(call, lazy, clock))[0]
        self.assertEqual(answer[-1][2], 2)
        self.assertEqual(events, ["clock", "call", "row1", "row2", "clock"])

        def fails(values):
            yield ((1, 3, 6), "INTEGER", 1)
            raise RuntimeError("late exception")

        with self.assertRaisesRegex(RuntimeError, "late exception"):
            asyncio.run(timed(call, fails, clock))
        with self.assertRaisesRegex(ValueError, "typed integer"):
            asyncio.run(timed(call, lambda _: [(None, "INTEGER", True)], clock))

    def test_process(self):
        cpu = min(os.sched_getaffinity(0))
        for code, want in [
            ('import os;os.write(2,b"note")', "stderr-output"),
            ('import os;os.write(2,b"!"*131072)', "stderr-output"),
            ('import os,time;os.write(1,b"{");time.sleep(9)', "timeout"),
            ('print("o"*524288)', "output-budget"),
            ("print(42)", "ok"),
        ]:
            with self.subTest(want=want):
                diag, out = capture(
                    [sys.executable, "-I", "-B", "-c", code], cpu, 0.8, stdout_limit=65536
                )
                self.assertEqual(diag["status"], want)
                self.assertEqual(out, b"42\n" if want == "ok" else None)
        self.assertGreaterEqual(memory()["VmRSS"], 1)


if __name__ == "__main__":
    unittest.main()

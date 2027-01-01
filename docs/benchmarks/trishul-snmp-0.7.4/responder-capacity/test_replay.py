"""Reject corrupted measurements and incomplete work; local JSON only."""

# ruff: noqa: PT009, PT027 -- dependency-free CLI uses stdlib unittest
import copy
import hashlib
import struct
import unittest
from pathlib import Path

from compact import cell_stats, summarize
from design import target, value
from replay import replay
from support import load_raw


class Negative(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load_raw(Path(__file__).parent / "smoke.json")

    def fails(self, change):
        data = copy.deepcopy(self.data)
        change(data, data["trials"][0]["cases"][0]["sample"])
        with self.assertRaises((ValueError, KeyError, StopIteration, TypeError, IndexError)):
            replay(data, iter(data["trials"]))

    def test_bad_memory(self):
        self.fails(lambda d, s: s["kib"].update(VmSize=2**22))

    def test_reversed_cpu(self):
        self.fails(lambda d, s: s["usage"].__setitem__(0, 1))

    def test_payload(self):
        self.fails(lambda d, s: s["lanes"][0].update(typed_receipt="0" * 64))

    def test_elapsed(self):
        self.fails(lambda d, s: s["lanes"][0].update(last_return_ns=10**30))

    def test_missing(self):
        self.fails(lambda d, s: d["trials"].pop())

    def test_wrong_arm(self):
        self.fails(lambda d, s: d["trials"][0].update(arm="P"))

    def test_guards(self):
        self.fails(lambda d, s: d["trials"][0]["client"]["header"]["guard"].update(as_bytes=[1, 1]))

    def test_other_artifact(self):
        self.fails(lambda d, s: d["trials"][0]["server"]["header"].update(packages={}))

    def test_failed_count(self):
        self.fails(lambda d, s: s["lanes"][0].update(failures=[[0, "T"]]))

    def test_histogram(self):
        self.fails(lambda d, s: s["valid_latency_hist_ns"][0].__setitem__(2, -1))

    def test_boundary(self):
        self.fails(lambda d, s: d["trials"][0]["client"].update(boundary_probes=[]))

    def test_raw_clock_order_and_exceptions(self):
        i = target(1, 128)
        sha = hashlib.sha256(struct.pack(">IIII", 1, i + 1, 2, value(i))).hexdigest()
        raw = {
            "lanes": [
                {
                    "samples": [[12, 7, "T"], [22, 10, "V"], [40, 12, "E:TransportError"]],
                    "typed_receipt": sha,
                }
            ],
            "span_ns": [100, 50],
            "guard": {},
            "usage": [1, 1],
            "kib": {},
        }
        compact = summarize(raw, 128, 1, 0, 3)
        self.assertEqual(
            cell_stats(compact, 128, 1, 0, 3)[:3],
            ({"T": 1, "S": 0, "B": 0, "V": 1, "E": 1}, 10, 10),
        )
        raw["lanes"][0]["samples"][1][0] = 15
        with self.assertRaises(ValueError):
            summarize(raw, 128, 1, 0, 3)


if __name__ == "__main__":
    unittest.main()

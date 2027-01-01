"""Offline config bounds, immutable staging, smoke replay and rejection tests."""
# ruff: noqa: PT009, PT027 - no pytest dependency for offline replay

import copy
import json
import os
import unittest
from pathlib import Path

import sustain


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(os.environ.get("SUSTAINED_EVIDENCE", str(sustain.HERE / "smoke.json")))
        cls.data = json.loads(path.read_text())

    def rejects(self, mut):
        d = copy.deepcopy(self.data)
        mut(d)
        with self.assertRaises((ValueError, KeyError, TypeError)):
            sustain.rows(d)

    def test_duration_bounds_and_orders(self):
        for n in (180, 212, 300):
            for order in ("TE", "ET", "swapped"):
                c = sustain.configuration(n, order)
                self.assertEqual(c["mode"], "full")
                self.assertEqual(c["seconds"], n)
        for n in (-2, 0, 3, 179, 301, 1e9, True):
            with self.assertRaises(ValueError):
                sustain.configuration(n, "TE")
        with self.assertRaises(ValueError):
            sustain.configuration(2, "swapped")

    def test_staged_durations_and_frozen_hashes(self):
        for order in ("TE", "ET", "swapped"):
            c = sustain.configuration(180, order)
            with sustain.stage(c) as x:
                self.assertEqual(x.original.SCH["full"]["seconds"], 180)
                self.assertEqual(x.original.SCH["full"]["placements"], c["placements"])
                self.assertEqual(x.original.SCH["phase_orders"], [["mixed"], ["mixed"]])
                for n, h in x.original.stamp().items():
                    if n != "workload.json":
                        self.assertEqual(h, sustain.MANIFEST["source_files"][n])

    def test_replay(self):
        rows = sustain.rows(self.data)
        self.assertTrue(rows)
        for w in self.data["matrix"]["runs"]:
            rs = [
                r
                for r in rows
                if r["placement"] == w["placement"] + 1 and r["trial"] == w["index"] + 1
            ]
            totals = rs[0]
            self.assertEqual(totals["scope"], "whole")
            for n in (
                "poll_scheduled",
                "poll_wire",
                "poll_eventually_completed",
                "trap_scheduled",
                "trap_sent",
                "trap_eventually_delivered",
                "completion_deadline_misses",
                "poll_actual_completions_in_bucket",
                "trap_actual_receipts_in_bucket",
            ):
                self.assertEqual(totals[n], sum(r[n] for r in rs[1:]))
            self.assertEqual(totals["poll_scheduled"], self.data["configuration"]["seconds"] * 10)
            self.assertEqual(totals["trap_scheduled"], self.data["configuration"]["seconds"] * 4)

    def test_forged_overlay(self):
        self.rejects(lambda d: d["effective_workload"]["schedule"].update(warm_seconds=99))

    def test_source_hash_changed(self):
        self.rejects(lambda d: d["original_source_files"].update({"worker.py": "0" * 64}))

    def test_script_hash_changed(self):
        self.rejects(lambda d: d["matrix"]["files"].update({"worker.py": "0" * 64}))

    def test_changed_duration(self):
        self.rejects(lambda d: d["configuration"].update(seconds=300))

    def test_extra_reset(self):
        self.rejects(
            lambda d: d["matrix"]["runs"][0]["phases"].insert(
                1, d["matrix"]["runs"][0]["phases"][0]
            )
        )

    def test_trap_missing(self):
        self.rejects(lambda d: d["matrix"]["runs"][0]["phases"][1]["worker"]["received"].pop())

    def test_forged_poll(self):
        self.rejects(
            lambda d: d["matrix"]["runs"][0]["phases"][1]["worker"].update(poll_digest="0" * 64)
        )

    def test_resource_above_cap(self):
        self.rejects(
            lambda d: d["matrix"]["runs"][0]["phases"][1]["worker"]["rss"][0].__setitem__(
                1, 1048577
            )
        )

    def test_candidate_proof_missing(self):
        self.rejects(lambda d: d["matrix"]["runs"][0]["os_before"].pop())


if __name__ == "__main__":
    unittest.main()

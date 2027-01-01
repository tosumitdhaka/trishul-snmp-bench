"""Negative replay and schema/census controls for local startup/MIB evidence."""

import copy
import json
import unittest

from replay import validate
from spec import HERE


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = json.loads((HERE / "startup-smoke.json").read_bytes())
        cls.m = json.loads((HERE / "mib-smoke.json").read_bytes())

    def bad(self, fn, mib=False):
        d = copy.deepcopy(self.m if mib else self.s)
        w = d["placements"][0]["blocks"][0]["workers"][0]
        z = w["result"]
        with self.assertRaises((ValueError, KeyError)):
            fn(d, w, z)
            validate(d)

    def test_good(self):
        self.assertEqual(validate(self.s)["workers"], 3)
        self.assertEqual(validate(self.m)["workers"], 2)

    def test_missing_startup_phase(self):
        self.bad(lambda d, w, z: z.pop("construct"))

    def test_wrong_import(self):
        self.bad(lambda d, w, z: z.update(root_version="bad"))

    def test_negative_clock(self):
        self.bad(lambda d, w, z: z["root_import"]["ns"].__setitem__(0, 0))

    def test_huge_rss(self):
        self.bad(lambda d, w, z: z["construct"]["after"].__setitem__(1, 2**20 + 1))

    def test_decreasing_rss(self):
        self.bad(lambda d, w, z: z["construct"]["after"].__setitem__(1, 1))

    def test_wrong_cpu(self):
        self.bad(lambda d, w, z: z["end_guard"].update(cpu=99))

    def test_relaxed_cap(self):
        self.bad(lambda d, w, z: w["initial"]["guard"].update(as_bytes=[2**31, 2**31]))

    def test_missing_wheel(self):
        self.bad(lambda d, w, z: d["wheels"].clear())

    def test_wrong_source(self):
        self.bad(lambda d, w, z: d["files"].update({"worker.py": "x"}))

    def test_invalid_order(self):
        self.bad(lambda d, w, z: w.update(arm="E"))

    def test_wrong_fixture(self):
        self.bad(lambda d, w, z: z["fixture"].clear(), True)

    def test_wrong_oid(self):
        self.bad(lambda d, w, z: z["uninst"]["first_oid"].pop(), True)

    def test_wrong_preload_count(self):
        self.bad(lambda d, w, z: z["census"].update(preloaded_symbols=1), True)

    def test_wrong_steady_proof(self):
        self.bad(lambda d, w, z: z["uninst"]["steady"].update(semantic_sha256="bad"), True)

    def test_missing_batch(self):
        self.bad(lambda d, w, z: z["uninst"]["steady"]["samples"].pop(), True)

    def test_no_cold_read(self):
        self.bad(lambda d, w, z: z["census"]["cold_sync"].update(io=[]), True)

    def test_wrong_read_thread(self):
        def change(d, w, z):
            for r in z["census"]["cold_thread"]["io"]:
                r["thread"] = "loop"

        self.bad(change, True)

    def test_path_not_sanitized(self):
        self.bad(
            lambda d, w, z: z["census"]["cold_sync"]["io"][0].update(artifact="fixture:/home/test"),
            True,
        )

    def test_bad_heartbeat(self):
        self.bad(lambda d, w, z: z["census"]["positive_control"].update(max_late_ns=-1), True)

    def test_bad_miss_count(self):
        self.bad(
            lambda d, w, z: z["census"]["negative_control"].update(missed_1ms_deadlines=-1), True
        )


if __name__ == "__main__":
    unittest.main()

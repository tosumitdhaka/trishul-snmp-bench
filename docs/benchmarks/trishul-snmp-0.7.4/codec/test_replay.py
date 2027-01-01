"""Strict rejection cases for native codec evidence; no network or SNMP packages."""

import copy
import json
import unittest

from replay import validate
from spec import CASES, HERE, expected


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads((HERE / "preflight.json").read_bytes())

    def bad(self, fn):
        d = copy.deepcopy(self.d)
        w = d["placements"][0]["blocks"][0]["workers"][0]
        r = w["result"]["rows"][0]
        with self.assertRaises((ValueError, KeyError)):
            fn(d, w, r)
            validate(d)

    def test_good(self):
        self.assertEqual(validate(self.d)["workers"], 2)

    def test_missing_case(self):
        self.bad(lambda d, w, r: w["result"]["rows"].pop())

    def test_wrong_wire(self):
        self.bad(lambda d, w, r: w["result"]["vectors"].update(get1="00"))

    def test_wrong_semantics(self):
        self.bad(lambda d, w, r: r.update(semantic_sha256="bad"))

    def test_bad_count(self):
        self.bad(lambda d, w, r: r.update(count=100))

    def test_missing_sample(self):
        self.bad(lambda d, w, r: r["samples"].pop())

    def test_negative_cpu(self):
        self.bad(lambda d, w, r: r["samples"][0].__setitem__(1, -2))

    def test_incomplete_verify(self):
        self.bad(lambda d, w, r: r.update(verified_messages=1))

    def test_wrong_order(self):
        self.bad(lambda d, w, r: w.update(arm="P"))

    def test_rss_cap(self):
        self.bad(lambda d, w, r: r["after"].__setitem__(1, 2**20 + 1))

    def test_decreasing_usage(self):
        self.bad(lambda d, w, r: r["after"].__setitem__(1, 1))

    def test_wrong_cap(self):
        self.bad(lambda d, w, r: w["initial"]["guard"].update(as_bytes=[2**31, 2**31]))

    def test_wrong_affinity(self):
        self.bad(lambda d, w, r: w["result"]["end_guard"].update(cpu=99))

    def test_wrong_wheel(self):
        self.bad(lambda d, w, r: d["wheels"].clear())

    def test_wrong_source(self):
        self.bad(lambda d, w, r: d["files"].update({"native.py": "bad"}))

    def test_valid_vectors(self):
        self.assertEqual([len(expected(n)[4]) for n in CASES], [1, 25, 1, 25, 3, 26, 1, 24])
        self.assertEqual(expected("v1_large")[0], 0)
        self.assertFalse(any(k == "counter64" for _, k, _ in expected("v1_large")[4]))


if __name__ == "__main__":
    unittest.main()

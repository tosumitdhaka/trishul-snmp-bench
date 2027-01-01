"""Negative census-integrity checks (no SNMP package imports)."""

import copy
import json
import unittest

from spec import HERE
from verify_numeric_probe import validate


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads((HERE / "numeric-default-probe.json").read_bytes())

    def bad(self, fn):
        d = copy.deepcopy(self.d)
        with self.assertRaises((ValueError, KeyError)):
            fn(d)
            validate(d)

    def test_good(self):
        self.assertEqual(validate(self.d)["first_numeric_get"]["artifact_read_success"], 0)

    def test_wrong_reply(self):
        self.bad(lambda d: d["client"]["typed_numeric_reply"].__setitem__(2, 23))

    def test_wrong_peer_count(self):
        self.bad(lambda d: d["peer"]["final"].update(handled=2))

    def test_bad_cap(self):
        self.bad(lambda d: d["client"]["guard"].update(as_bytes=[2**31, 2**31]))

    def test_bad_default(self):
        self.bad(lambda d: d["client"].update(default_bundle_argument="supplied"))

    def test_missing_positive(self):
        self.bad(lambda d: d["client"]["phases"].update(positive_cold_symbolic=[]))

    def test_wrong_read_thread(self):
        self.bad(
            lambda d: d["client"]["phases"]["positive_cold_symbolic"][1].update(thread="worker-1")
        )

    def test_artifact_read_in_default(self):
        self.bad(
            lambda d: d["client"]["phases"]["first_numeric_get"].append(
                {
                    "artifact": "fixture:BENCH-00-MIB.json",
                    "count": 1,
                    "mechanism": "path-read_bytes-success",
                    "thread": "loop",
                }
            )
        )

    def test_code_not_artifact(self):
        self.bad(
            lambda d: d["client"]["phases"]["public_api_import"][0].update(
                artifact="fixture:thing.json"
            )
        )

    def test_private_path(self):
        self.bad(
            lambda d: d["client"]["phases"]["positive_cold_symbolic"][0].update(
                artifact="fixture:/private/x"
            )
        )


if __name__ == "__main__":
    unittest.main()

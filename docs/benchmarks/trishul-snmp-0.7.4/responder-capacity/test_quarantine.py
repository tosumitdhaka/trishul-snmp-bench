"""Additional negative tests for the failed full study, never replacing strict replay."""

import copy
import unittest
from pathlib import Path

from quarantine import audit, verify_strict_rejection
from support import load_raw

# ruff: noqa: PT009, PT027 -- stdlib-only executable tests


class Rejection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.obj = load_raw(Path(__file__).parent / "full.json")

    def test_original_remains_rejected(self):
        verify_strict_rejection(self.obj)
        rows = audit(self.obj, iter(self.obj["trials"]))
        self.assertEqual({r["trial"] for r in rows if r["resource_status"] == "REJECTED"}, {27})
        blocked = [r for r in rows if r["comparison_status"] != "eligible"]
        self.assertEqual({r["trial"] for r in blocked}, {27, 33})
        self.assertTrue(all(r["valid_req_per_s"] is None for r in blocked))

    def bad(self, change):
        data = copy.deepcopy(self.obj)
        change(data["trials"])
        with self.assertRaises((ValueError, KeyError, StopIteration)):
            audit(data, iter(data["trials"]))

    def test_no_repair(self):
        self.bad(lambda t: t[26]["client_end"]["kib"].update(VmHWM=25232))

    def test_no_different_dip(self):
        self.bad(lambda t: t[26]["client_end"]["kib"].update(VmHWM=25187))

    def test_second_reversal(self):
        self.bad(lambda t: t[0]["server_end"]["kib"].update(VmHWM=1))

    def test_no_second_metric_exception(self):
        self.bad(lambda t: t[26]["client_end"]["usage"].__setitem__(1, 28799))

    def test_new_bounds_failure(self):
        self.bad(lambda t: t[0]["client_end"]["kib"].update(VmSize=2**22))

    def test_invalid_typed_receipt_rejected(self):
        self.bad(lambda t: t[26]["cases"][-1]["sample"]["lanes"][0].update(typed_receipt="0" * 64))


if __name__ == "__main__":
    unittest.main()

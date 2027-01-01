# ruff: noqa: PT009, PT027  # stdlib unittest
import unittest

from quiet import check, observe


class Quiet(unittest.TestCase):
    def test_empty(self):
        check(observe(lambda _: False))

    def test_extra_is_not_next_phase(self):
        it = iter([True, False])
        receipt = observe(lambda _: next(it))
        self.assertEqual(receipt["extra"], 1)
        with self.assertRaisesRegex(ValueError, "late/extra"):
            check(receipt)

    def test_count_bound(self):
        receipt = observe(lambda _: True)
        self.assertEqual(receipt, {"window_ms": 25, "extra": 16, "limited": True})
        with self.assertRaisesRegex(ValueError, "late/extra"):
            check(receipt)


if __name__ == "__main__":
    unittest.main()

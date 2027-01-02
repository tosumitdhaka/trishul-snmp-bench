"""Stdlib unit tests for the consumer evidence protocol, no consumer dependency."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from suites.smi import consumer_probe as p


def ctx(profile="synthetic-unique"):
    return {"producer": "python", "version": "0.6.3", "source_commit": "a" * 40,
            "artifact_sha256": "b" * 64, "source_manifest_sha256": "c" * 64,
            "mode": "strict", "batch": 0, "profile": profile}


def seal(obj):
    obj["evidence_sha256"] = p.commit("consumer-evidence", {
        k: v for k, v in obj.items() if k != "evidence_sha256"})
    return obj


def expected(profile="synthetic-unique"):
    # Fixed independent test fixture summary; do not derive from a receipt.
    modules = {"synthetic-unique": 2, "synthetic-collision": 3, "synthetic-ancestor": 4}[profile]
    return {"bundle": {"files_sha256": "f" * 64, "files": modules + 2,
                       "modules": modules, "bytes": 100}, "index_policy_met": True}


def receipt(profile="synthetic-unique"):
    context = ctx(profile)
    bundle = expected(profile)["bundle"]
    modules = bundle["modules"]
    rows = []
    for lazy in (False, True):
        for spec in p.plan(context["profile"]):
            qualified = spec["kind"] in {"qualified", "qualified_typed"}
            oid = p.ANCHOR if spec["id"] == "anchor" else p.KEY
            if qualified and spec["target"].endswith(".0"):
                oid += ".0"
            owner, typed = spec["owner"], spec["typed"]
            if not lazy and spec["priming"]:
                owner, typed = p.NEW, ["INTEGER", "degrees", "fault", "fault(1)", 1]
            if spec["id"] == "cold-prefix":
                if lazy:
                    oid = p.KEY.rsplit(".", 1)[0]
                else:
                    owner = p.NEW
            loaded = ([0, int(bool(spec["priming"])),
                       modules if spec["reads"] == "all" else spec["reads"]]
                      if lazy else [modules] * 3)
            rows.append({"id": spec["id"], "lazy": lazy, "status": "ok",
                         "loaded": loaded,
                         "owner_sha256": p.owner_hash(owner),
                         "answer_sha256": "d" * 64, "exact": qualified or oid == spec["target"],
                         "oid_sha256": p.commit("numeric-oid", list(map(int, oid.split(".")))),
                         "typed_sha256": p.commit("typed", typed) if typed else None})
    return seal({"schema": 1, "context": context, "consumer": {
        "version": p.VERSION, "source_commit": p.COMMIT, "wheel_sha256": p.WHEEL_SHA,
        "installed_files": 51, "payload_sha256": p.PAYLOAD_SHA},
        "bundle": bundle, "plan_sha256": p.commit("query-plan", p.plan(profile)), "rows": rows,
        "index_policy_met": True, "checks": len(rows), "expectations_met": len(rows), "no_timing": True,
        "known_negative_queries": p.known_negatives(profile), "status": "OBSERVED_PENDING_REVIEW"})


def row(raw, id_, lazy=True):
    return next(r for r in raw["rows"] if r["id"] == id_ and r["lazy"] is lazy)


def real_receipt():
    # A fixed synthetic receipt shape for the real VRRP/FS query plan. This
    # is not a real vendor run and the numeric FS owner/count remain arbitrary.
    profile = "real-vrrp-fs"
    context = {**ctx(profile), "batch": 3}
    summary = {"bundle": {"files_sha256": "f" * 64, "files": 517, "modules": 515,
                          "bytes": 1000}, "index_policy_met": True}
    specs = p.plan(profile)
    witness = {"vrrp-root-qualified": "1.3.6.1.2.1.68",
               "vrrp-scalar-qualified": "1.3.6.1.2.1.68.1.1",
               "fs-products-qualified": "1.3.6.1.4.1.52642.1",
               "fs-switch-qualified": "1.3.6.1.4.1.52642.1.1"}
    rows = []
    for lazy in (False, True):
        for spec in specs:
            qualified = spec["kind"] == "qualified"
            query = witness[spec["id"]] if qualified else spec["target"]
            oid = query.removesuffix(".0") if spec["id"] == "vrrp-instance" else query
            owner = spec["owner"] or (spec["target"] if qualified else "FS-SMI::fs")
            nloads = 1 if qualified or spec["reads"] is not None else 3
            rows.append({"id": spec["id"], "lazy": lazy, "status": "ok",
                         "loaded": [0, 0, nloads] if lazy else [515] * 3,
                         "owner_sha256": p.owner_hash(owner), "answer_sha256": "d" * 64,
                         "typed_sha256": "e" * 64 if spec["kind"] == "typed" else None,
                         "exact": oid == query,
                         "oid_sha256": p.commit("numeric-oid", list(map(int, oid.split("."))))})
    result = seal({"schema": 1, "context": context, "consumer": {
        "version": p.VERSION, "source_commit": p.COMMIT, "wheel_sha256": p.WHEEL_SHA,
        "installed_files": 51, "payload_sha256": p.PAYLOAD_SHA},
        "bundle": copy.deepcopy(summary["bundle"]), "plan_sha256": p.commit("query-plan", specs),
        "rows": rows, "index_policy_met": True, "checks": len(rows), "expectations_met": len(rows),
        "no_timing": True, "known_negative_queries": [], "status": "OBSERVED_PENDING_REVIEW"})
    return result, context, summary


class ConsumerReceiptTests(unittest.TestCase):
    def validate(self, raw, profile="synthetic-unique"):
        return p.validate_receipt(raw, ctx(profile), expected(profile))

    def test_valid_fixture_receipt(self):
        self.assertTrue(self.validate(receipt()))

    def test_raw_metadata_is_rejected_even_if_resealed(self):
        raw = receipt()
        raw["rows"][0]["description"] = "secret"
        with self.assertRaises(ValueError):
            self.validate(seal(raw))

    def test_no_missing_or_duplicate_or_reordered_probe(self):
        for op in ("omit", "repeat", "reverse"):
            raw = receipt()
            if op == "omit":
                raw["rows"].pop()
            elif op == "repeat":
                raw["rows"][1] = copy.deepcopy(raw["rows"][0])
            else:
                raw["rows"].reverse()
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.validate(seal(raw))

    def test_wrong_bundle_consumer_and_query_plan(self):
        for group, key, value in (("bundle", "files_sha256", "8" * 64),
                                  ("consumer", "payload_sha256", "8" * 64),
                                  ("consumer", "wheel_sha256", "8" * 64),
                                  (None, "plan_sha256", "8" * 64)):
            raw = receipt()
            (raw[group] if group else raw)[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate(seal(raw))

    def test_resealed_bundle_size_count_and_policy_cannot_drift(self):
        raw = receipt()
        raw["bundle"]["bytes"] += 1
        with self.assertRaises(ValueError):
            self.validate(seal(raw))
        profile = "synthetic-collision"
        raw = receipt(profile)
        raw["bundle"]["modules"] += 1
        raw["bundle"]["files"] += 1
        for measured in raw["rows"]:
            if not measured["lazy"]:
                measured["loaded"] = [4] * 3
            elif measured["id"] == "cold":
                measured["loaded"][2] = 4
        with self.assertRaises(ValueError):
            self.validate(seal(raw), profile)
        raw = receipt()
        raw.update(index_policy_met=False, status="HOLD")
        with self.assertRaises(ValueError):
            self.validate(seal(raw))

    def test_resealed_false_exact_and_load_transitions(self):
        for profile, id_, field, value in (
            ("synthetic-unique", "anchor", "exact", False),
            ("synthetic-unique", "instance", "exact", True),
            ("synthetic-unique", "qualified", "exact", False),
            ("synthetic-unique", "anchor", "loaded", [0, 1, 1]),
            ("synthetic-collision", "old-warm", "loaded", [0, 0, 1]),
            ("synthetic-ancestor", "cold-prefix", "exact", True),
        ):
            with self.subTest(profile=profile, id=id_, field=field):
                raw = receipt(profile)
                row(raw, id_)[field] = value
                with self.assertRaises(ValueError):
                    self.validate(seal(raw), profile)
                raw["expectations_met"] -= 1
                raw["status"] = "HOLD"
                self.assertFalse(self.validate(seal(raw), profile))

    def test_real_laziness_and_qualified_owner_resealed_controls(self):
        raw, context, summary = real_receipt()
        self.assertTrue(p.validate_receipt(raw, context, summary))
        # Numeric FS counts are observed (not forced to one); a valid warm
        # metadata lookup can touch additional provider modules.
        self.assertEqual(row(raw, "fs-root")["loaded"], [0, 0, 3])
        for id_, lazy, field, value in (
            ("fs-root", True, "loaded", [0, 0, 0]),
            ("fs-products-qualified", True, "loaded", [0, 0, 100]),
            ("fs-products-qualified", True, "owner_sha256", "8" * 64),
            ("fs-products-qualified", False, "owner_sha256", "8" * 64),
        ):
            with self.subTest(id=id_, lazy=lazy, field=field):
                candidate = copy.deepcopy(raw)
                row(candidate, id_, lazy)[field] = value
                with self.assertRaises(ValueError):
                    p.validate_receipt(seal(candidate), context, summary)
                candidate["expectations_met"] -= 1
                candidate["status"] = "HOLD"
                self.assertFalse(p.validate_receipt(seal(candidate), context, summary))
        # Qualified typed .0 keeps the predeclared owner without the suffix.
        self.assertTrue(self.validate(receipt()))
        typed = receipt()
        row(typed, "qualified")["owner_sha256"] = p.owner_hash(p.OLD + ".0")
        with self.assertRaises(ValueError):
            self.validate(seal(typed))

    def test_positive_qualified_instance_and_known_lazy_prefix(self):
        for profile in ("synthetic-unique", "synthetic-collision", "synthetic-ancestor"):
            self.assertTrue(self.validate(receipt(profile), profile))
        raw = receipt("synthetic-ancestor")
        self.assertFalse(row(raw, "cold-prefix")["exact"])
        self.assertFalse(row(raw, "warm-exact")["exact"])  # typed .0 instance
        self.assertTrue(row(raw, "cold-prefix", False)["exact"])

    def test_wrong_expected_owner_typed_and_oid_not_silent(self):
        for field in ("owner_sha256", "typed_sha256", "oid_sha256"):
            raw = receipt()
            raw["rows"][2][field] = "8" * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.validate(seal(raw))  # still claims all expectations
            raw["expectations_met"] = 7
            raw["status"] = "HOLD"
            self.assertFalse(self.validate(seal(raw)))  # honest adverse receipt

    def test_counts_and_digest_bounds(self):
        raw = receipt()
        raw["rows"][0]["loaded"] = [2, 1, 3]
        with self.assertRaises(ValueError):
            self.validate(seal(raw))
        raw = receipt()
        raw["rows"][0]["loaded"] = [True, 2, 2]
        with self.assertRaises(ValueError):
            self.validate(seal(raw))
        raw = receipt()
        raw["evidence_sha256"] = "9" * 64
        with self.assertRaises(ValueError):
            self.validate(raw)

    def test_old_defects_are_explicit_not_go_claims(self):
        self.assertEqual(p.known_negatives("synthetic-collision"), ["cold", "old-warm"])
        self.assertEqual(p.known_negatives("synthetic-partial"), ["partial-qualified", "partial-numeric"])
        self.assertTrue(p.index_policy("synthetic-collision", {}))
        self.assertFalse(p.index_policy("synthetic-collision", {p.KEY: {}}))
        self.assertFalse(p.index_policy("synthetic-partial", {"9": {}}))
        raw = receipt()
        raw["known_negative_queries"] = ["fake"]
        with self.assertRaises(ValueError):
            self.validate(seal(raw))

    def test_real_plan_fixed_exact_batch(self):
        context = ctx("real-vrrp-fs")
        with self.assertRaises(ValueError):
            p.context(context)
        context["batch"] = 3
        self.assertEqual(p.context(context), context)
        self.assertEqual(len(p.plan("real-vrrp-fs")) * 2, 20)
        self.assertEqual(len(p.plan("real-nscrtv")) * 2, 4)
        self.assertEqual(len(p.plan("real-zyxel")) * 2, 2)

    def test_inventory_and_files_commitment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "X.json").write_bytes(b"{}")
            (root / "manifest.json").write_text(json.dumps({
                "schema_version": "1.1", "modules": [{"module": "X", "file": "X.json"}]}))
            (root / "oid_index.json").write_text(json.dumps({"schema_version": "1.1", "oids": {}}))
            found, _ = p.inventory(root)
            self.assertEqual(found["modules"], 1)
            self.assertEqual(found["files"], 3)
            pairs = sorted([[x.name, p.h(x.read_bytes())] for x in root.iterdir()])
            self.assertEqual(found["files_sha256"], p.files_sha(pairs))
            self.assertEqual(p.expected_bundle_from_disk(root, "synthetic-missing", p.files_sha(pairs)),
                             {"bundle": found, "index_policy_met": True})
            with self.assertRaises(ValueError):
                p.expected_bundle_from_disk(root, "synthetic-missing", "0" * 64)
            # Expected index truth is independently derived, not receipt-controlled.
            self.assertFalse(p.expected_bundle_from_disk(root, "synthetic-unique",
                                                        p.files_sha(pairs))["index_policy_met"])
            with self.assertRaises(ValueError):
                p.files_sha(list(reversed(pairs)))
            (root / "extra.json").write_text("raw")
            with self.assertRaises(ValueError):
                p.inventory(root)

    def test_invalid_sidecar_or_unsafe_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "X.json").write_bytes(b"{}")
            (root / "manifest.json").write_text('{"schema_version":"1.1","schema_version":"1.1"}')
            (root / "oid_index.json").write_text('{"schema_version":"1.1","oids":{}}')
            with self.assertRaises(ValueError):
                p.inventory(root)
        self.assertFalse(p.safe_name("../x.json"))
        self.assertFalse(p.safe_name("/x.json"))
        self.assertFalse(p.safe_name("x.json\n"))
        self.assertFalse(p.safe_name(".hidden.json"))


if __name__ == "__main__":
    unittest.main()

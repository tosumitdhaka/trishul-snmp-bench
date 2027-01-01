import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from core import artifacts, common


class CommonLimitsAndEnvTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_custom_limit_read_write_parse(self):
        payload = {"k": "v" * 20}
        encoded = common.encode(payload)
        path = self.dir / "item.json"

        # Accept within custom limit
        written = common.write(path, payload, limit=len(encoded))
        self.assertEqual(written, encoded)
        self.assertEqual(common.read(path, limit=len(encoded)), payload)
        self.assertEqual(common.parse(encoded, limit=len(encoded)), payload)

        # Reject over custom limit
        over_path = self.dir / "over.json"
        with self.assertRaises(ValueError):
            common.write(over_path, payload, limit=len(encoded) - 1)
        self.assertFalse(over_path.exists())
        with self.assertRaises(ValueError):
            common.read(path, limit=len(encoded) - 1)
        with self.assertRaises(ValueError):
            common.parse(encoded, limit=len(encoded) - 1)

    def test_invalid_and_bool_limit_rejected(self):
        path = self.dir / "x.json"
        path.write_text("{}", encoding="utf-8")
        for bad in (0, -1, True, False, 1.5, "10", None):
            with self.subTest(limit=bad):
                with self.assertRaises(ValueError):
                    common.read(path, limit=bad)
                with self.assertRaises(ValueError):
                    common.write(self.dir / f"bad-{id(bad)}.json", {}, limit=bad)
                with self.assertRaises(ValueError):
                    common.parse(b"{}", limit=bad)
                with self.assertRaises(ValueError):
                    common.run_process([sys.executable, "-c", "pass"], limit=bad)
                with self.assertRaises(ValueError):
                    common.protocol([sys.executable, "-c", "pass"], {}, limit=bad)

    @unittest.skipUnless(os.name == "posix", "POSIX process boundary")
    def test_run_process_and_protocol_custom_limit(self):
        ok_code, ok_out, ok_err = common.run_process(
            [sys.executable, "-c", "import sys; sys.stdout.write('{\"ok\":true}')"],
            limit=32,
        )
        self.assertEqual(ok_code, 0)
        self.assertEqual(json.loads(ok_out.decode("utf-8")), {"ok": True})
        self.assertEqual(ok_err, b"")

        with self.assertRaises(ValueError):
            common.run_process(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 64)"],
                limit=32,
            )

        res = common.protocol(
            [sys.executable, "-c", "import json,sys; print(json.dumps(json.load(sys.stdin)))"],
            {"n": 7},
            limit=32,
        )
        self.assertEqual(res, {"n": 7})

        with self.assertRaises(ValueError):
            common.protocol(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 64)"],
                {},
                limit=32,
            )

    @unittest.skipUnless(os.name == "posix", "POSIX process boundary")
    def test_extra_env_allowlist_isolation(self):
        script = (
            "import json, os; "
            "print(json.dumps({'declared': os.environ.get('BENCH_DECLARED'), "
            "'mibdirs': os.environ.get('MIBDIRS'), "
            "'secret': os.environ.get('BENCH_HOST_SECRET')}))"
        )
        with mock.patch.dict(os.environ, {"BENCH_HOST_SECRET": "do-not-leak"}, clear=False):
            code, out, _ = common.run_process(
                [sys.executable, "-c", script],
                extra_env={"BENCH_DECLARED": "allowed-value", "MIBDIRS": ""},
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                json.loads(out.decode("utf-8")),
                {"declared": "allowed-value", "mibdirs": "", "secret": None},
            )

            proto_out = common.protocol(
                [sys.executable, "-c", script],
                {},
                extra_env={"BENCH_DECLARED": "proto-value", "MIBDIRS": ""},
            )
            self.assertEqual(
                proto_out,
                {"declared": "proto-value", "mibdirs": "", "secret": None},
            )

    def test_extra_env_rejects_nul_and_invalid_entries(self):
        bad_envs = (
            {"BAD\x00KEY": "val"},
            {"GOOD_KEY": "bad\x00val"},
            {"": "val"},
            {"PATH": ""},
            {"BAD=KEY": "val"},
            {123: "val"},
            {"GOOD_KEY": 123},
            ["not", "a", "dict"],
        )
        for env in bad_envs:
            with self.subTest(extra_env=env):
                with self.assertRaises(ValueError):
                    common.run_process([sys.executable, "-c", "pass"], extra_env=env)
                with self.assertRaises(ValueError):
                    common.protocol([sys.executable, "-c", "pass"], {}, extra_env=env)


class ArtifactsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "store"
        self.src = self.root / "src"
        self.src.mkdir()

    def test_safe_artifact_name(self):
        for good in ("walk.json", "ir_v1-2.sarif", "A.b-c_0"):
            self.assertEqual(artifacts.safe_artifact_name(good), good)

        for bad in (
            "",
            ".",
            "..",
            "../evil.json",
            "a..b",
            "/abs/path.json",
            "sub/file.json",
            "sub\\file.json",
            "nul\x00name.json",
            "space name.json",
            None,
        ):
            with self.subTest(name=bad):
                with self.assertRaises(ValueError):
                    artifacts.safe_artifact_name(bad)

    def test_put_artifact_and_verify(self):
        data = b"bulk-walk-payload\n" * 10
        rec = artifacts.put_artifact(self.store, "walk-1.bin", data, max_bytes=1024)
        self.assertEqual(
            rec,
            {
                "name": "walk-1.bin",
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
        )
        self.assertTrue(artifacts.verify_artifact(self.store, rec))

        # Exclusive write rejects duplicate
        with self.assertRaises(FileExistsError):
            artifacts.put_artifact(self.store, "walk-1.bin", b"other")

        # Oversize rejected
        with self.assertRaises(ValueError):
            artifacts.put_artifact(self.store, "too-big.bin", b"0123456789", max_bytes=9)
        self.assertFalse((self.store / "too-big.bin").exists())

        # Path traversal rejected
        with self.assertRaises(ValueError):
            artifacts.put_artifact(self.store, "../escape.bin", b"x")

    def test_put_artifact_file_streaming_and_exclusive(self):
        # Larger than _CHUNK_SIZE (64 KiB) to exercise streaming loop
        payload = (b"0123456789abcdef" * 4096) + b"tail"
        source = self.src / "large.sarif"
        source.write_bytes(payload)

        rec = artifacts.put_artifact_file(self.store, "large.sarif", source, max_bytes=len(payload))
        self.assertEqual(rec["name"], "large.sarif")
        self.assertEqual(rec["bytes"], len(payload))
        self.assertEqual(rec["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertTrue(artifacts.verify_artifact(self.store, rec))

        # Duplicate exclusive write rejected
        with self.assertRaises(FileExistsError):
            artifacts.put_artifact_file(self.store, "large.sarif", source)

        # Oversize rejected
        with self.assertRaises(ValueError):
            artifacts.put_artifact_file(self.store, "over.sarif", source, max_bytes=len(payload) - 1)
        self.assertFalse((self.store / "over.sarif").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks")
    def test_symlink_rejection(self):
        real_file = self.src / "real.bin"
        real_file.write_bytes(b"real-bytes")
        link = self.src / "link.bin"
        link.symlink_to(real_file)

        with self.assertRaises(ValueError):
            artifacts.put_artifact_file(self.store, "from-link.bin", link)
        self.assertFalse((self.store / "from-link.bin").exists())

        self.store.mkdir(parents=True, exist_ok=True)
        store_link = self.store / "sym.bin"
        store_link.symlink_to(real_file)
        bad_rec = {
            "name": "sym.bin",
            "bytes": len(b"real-bytes"),
            "sha256": hashlib.sha256(b"real-bytes").hexdigest(),
        }
        self.assertFalse(artifacts.verify_artifact(self.store, bad_rec))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFOs")
    def test_fifo_rejection(self):
        fifo = self.src / "pipe.bin"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            artifacts.put_artifact_file(self.store, "from-fifo.bin", fifo)
        self.assertFalse((self.store / "from-fifo.bin").exists())

        self.store.mkdir(parents=True, exist_ok=True)
        store_fifo = self.store / "stored-pipe.bin"
        os.mkfifo(store_fifo)
        rec = {
            "name": "stored-pipe.bin",
            "bytes": 0,
            "sha256": hashlib.sha256(b"").hexdigest(),
        }
        self.assertFalse(artifacts.verify_artifact(self.store, rec))

    def test_verify_detects_tampering_and_bad_records(self):
        data = b"original-artifact-data"
        rec = artifacts.put_artifact(self.store, "check.bin", data)
        self.assertTrue(artifacts.verify_artifact(self.store, rec))

        # Same length, different content (digest mismatch)
        (self.store / "check.bin").write_bytes(b"ORIGINAL-artifact-data")
        self.assertFalse(artifacts.verify_artifact(self.store, rec))

        # Different length
        (self.store / "check.bin").write_bytes(b"short")
        self.assertFalse(artifacts.verify_artifact(self.store, rec))

        # Malformed or unsafe records
        for bad in (
            None,
            {},
            {**rec, "name": "../check.bin"},
            {**rec, "bytes": True},
            {**rec, "bytes": -1},
            {**rec, "sha256": "not-a-digest"},
            {**rec, "name": "missing.bin"},
        ):
            with self.subTest(record=bad):
                self.assertFalse(artifacts.verify_artifact(self.store, bad))


if __name__ == "__main__":
    unittest.main()

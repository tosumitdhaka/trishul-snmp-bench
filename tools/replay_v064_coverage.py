"""Replay only the exact successful v0.6.4 historical corpus artifacts.

Use the immutable MIT-licensed upstream reader as supplied files (no network,
no third-party execution from an unverified ref). This preserves historical
normalization and policy; the newer ordered profile is a different protocol.
"""
import argparse
import io
import json
import subprocess
import sys
import zipfile
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

LOCK = Path(__file__).resolve().parents[1] / "suites/smi/v064-historic-reader-lock.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify_reader(directory, lock):
    directory = Path(directory).resolve(strict=True)
    names = list(directory.iterdir())
    require({p.name for p in names} == set(lock["reader"])
            and all(p.is_file() and not p.is_symlink() for p in names),
            "unexpected historical reader files")
    for p in names:
        expected = lock["reader"][p.name]
        require(p.stat().st_size == expected["bytes"]
                and sha256(p.read_bytes()).hexdigest() == expected["sha256"],
                "historical reader hash mismatch")
    return directory


def replay(mode, archive, reader, lock):
    require(sys.version_info[:3] == (3, 12, 16), "historical reader requires CPython 3.12.16")
    require(mode in lock["artifacts"], "unknown historical mode")
    reader = verify_reader(reader, lock)
    expected = lock["artifacts"][mode]
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size < 128 << 20,
            "unexpected historical archive")
    raw = archive.read_bytes()
    require(sha256(raw).hexdigest() == expected["outer_sha256"], "historical outer hash mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(len(z.namelist()) == 3 and
                set(z.namelist()) == {"sanitized-evidence.zip", "workflow.json", "EVIDENCE.sha256"},
                "unexpected historical archive members")
        inner = z.read("sanitized-evidence.zip")
        workflow = json.loads(z.read("workflow.json"))
        require(sha256(inner).hexdigest() == expected["inner_sha256"]
                == z.read("EVIDENCE.sha256").decode().split()[0],
                "historical inner hash mismatch")
        require(workflow["mode"] == mode and workflow["run_id"] == lock["run_id"]
                and workflow["attempt"] == 1 and workflow["exit_code"] == 0,
                "historical run mismatch")
    # The exact original verifier is bounded and independently inspected.
    # Never add ambient credentials, PYTHONPATH or candidate code to its environment.
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "sanitized-evidence.zip").write_bytes(inner)
        p = subprocess.run([sys.executable, "-I", "-B", str(reader / "safe_export.py"), str(root),
                            mode, str(lock["run_id"]), lock["method_commit"]],
                           capture_output=True, timeout=480,
                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TZ": "UTC"},
                           check=False)
        require(p.returncode == 0 and sha256(p.stdout).hexdigest() == expected["inner_sha256"],
                "historical reader replay failed")
        with zipfile.ZipFile(io.BytesIO(p.stdout)) as z:
            summary = json.loads(z.read("summary.json"))
    pair = {"accepted": expected["accepted"], "failed": expected["failed"]}
    require(summary["audited_batch_count"] == 10 and summary["no_timing"] is True
            and not summary["hold_codes"] and summary["totals"]["A"] == summary["totals"]["B"] == pair
            and summary["totals"]["gained"] == summary["totals"]["lost"] == 0,
            "historical status mismatch")
    return {"mode": mode, "run_id": lock["run_id"], "replay_exact_zip": True,
            "sha256": expected["inner_sha256"], "batches": 10,
            "totals": summary["totals"], "no_timing": True}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("strict", "permissive"))
    p.add_argument("archive", type=Path)
    p.add_argument("reader", type=Path)
    args = p.parse_args()
    print(json.dumps(replay(args.mode,args.archive,args.reader,json.loads(LOCK.read_text())),sort_keys=True))


if __name__ == "__main__":
    main()

"""Build the fixture reproducibly from any checkout; no package manager or global installation."""

import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

from bridge import need, sha
from process import capture


def compile_binary(toolchain, out, expected=None):
    toolchain = toolchain.resolve()
    out = out.resolve()
    compiler = toolchain / "bin/rustc"
    cpu = min(os.sched_getaffinity(0))
    info, version = capture([compiler, "--version"], cpu, 20)
    need(
        info["status"] == "ok" and version.strip() == b"rustc 1.85.1 (4eb161250 2025-03-15)",
        "compiler identity",
    )
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp)
        logical = Path("harness-integrator/docs/benchmarks/common-harness/v2/peer.rs")
        (work / logical.parent).mkdir(parents=True)
        original = Path(__file__).with_name("peer.rs")
        shutil.copyfile(original, work / logical)
        argv = [
            compiler,
            "--edition=2021",
            "--sysroot",
            toolchain,
            "-C",
            "opt-level=1",
            "-C",
            "codegen-units=1",
            "-C",
            "debuginfo=0",
            "--crate-name",
            "neutral_fixture",
            logical,
            "-o",
            "fixture",
        ]
        diag, _ = capture(argv, cpu, 90, cwd=work)
        need(diag["status"] == "ok", "fixture build failed")
        h = sha((work / "fixture").read_bytes())
        need(expected is None or h == expected, "unexpected fixture binary")
        os.link(work / "fixture", out)  # atomic exclusive destination
        return {
            "source_sha256": sha(original.read_bytes()),
            "binary_sha256": h,
            "rustc": version.strip().decode(),
        }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("toolchain", type=Path)
    p.add_argument("new_executable", type=Path)
    p.add_argument("--expect")
    a = p.parse_args()
    print(json.dumps(compile_binary(a.toolchain, a.new_executable, a.expect), sort_keys=True))

"""Verify the exact reusable-workflow controller, independently of caller refs."""

import os
import re
import subprocess
from pathlib import Path

REPO = "tosumitdhaka/trishul-snmp-bench"
CALLER = "tosumitdhaka/trishul-smi"
FILE = ".github/workflows/guarded-smi-bench.yml"
HERE = Path(__file__).resolve().parent


def require(ok, why):
    if not ok:
        raise ValueError(why)


def git(root, *args):
    env = {
        "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0",
    }
    return subprocess.run(
        ["/usr/bin/git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True, text=True,
    ).stdout.strip()


def verify(here, env, get=git):
    workspace = Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    root = workspace / ".trishul-bench-controller"
    sha, ref = env.get("BENCH_CONTROLLER_SHA", ""), env.get("BENCH_CONTROLLER_REF", "")
    require(
        env.get("GITHUB_REPOSITORY") == CALLER
        and env.get("GITHUB_REF") == "refs/heads/main"
        and env.get("GITHUB_WORKFLOW_REF") == f"{CALLER}/.github/workflows/benchmark.yml@refs/heads/main"
        and env.get("BENCH_CONTROLLER_REPO") == REPO
        and re.fullmatch(r"[0-9a-f]{40}", sha)
        and ref.startswith(f"{REPO}/{FILE}@"),
        "unsupported caller or unverified reusable workflow identity",
    )
    require(root.is_dir() and not root.is_symlink()
            and here.resolve() == root / "suites/smi/guarded", "unexpected controller directory")
    require(get(root, "remote", "get-url", "origin") in {f"https://github.com/{REPO}", f"https://github.com/{REPO}.git"}
            and get(root, "rev-parse", "--verify", "HEAD^{commit}") == sha,
            "controller checkout differs from the called workflow SHA")
    require(not get(root, "status", "--porcelain", "--untracked-files=all", "--", "suites/smi/guarded", FILE),
            "controller source is not the clean pinned commit")
    return sha


if __name__ == "__main__":
    try:
        verify(HERE, os.environ)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError):
        raise SystemExit("HOLD: reusable-workflow controller identity unverified") from None

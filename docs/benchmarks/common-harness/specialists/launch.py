# ruff: noqa: S603, E501  # Local pinned commands, exact generated source strings.
"""Config-driven, explicitly derivative specialist smoke. Never edits a historical study."""

import argparse
import json
import os
import platform
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from contract import digest, need, pack, sha
from install import audit_wheel, prepare
from meta import (
    ANCHOR,
    COMMON,
    HERE,
    PROFILES,
    SCHEMA,
    api,
    config,
    descriptor,
    lock,
    source,
)
from negative import reject_corruptions
from patch import transform


def snapshot():
    return {
        str(p.relative_to(COMMON)): sha(p.read_bytes())
        for p in sorted(
            [
                *HERE.glob("*.py"),
                HERE / "sources.json",
                COMMON / "contract.py",
                COMMON / "configuration.py",
                COMMON / "install.py",
            ]
        )
        if p.name != "test_launch.py"
    }


def interpreter():
    return {
        "version": platform.python_version(),
        "implementation": platform.python_implementation(),
        "sha256": sha(Path(sys.executable).read_bytes()),
    }


def stage(profile, trial, roles, rows, orig, rt):
    desc = descriptor(profile, trial, roles, rows, orig, rt, PROFILES[profile][2])
    _, template = transform(orig, rows, "neutral-derivative-placeholder", rt["sha256"])
    identity = digest([desc, template, snapshot()])
    values, edits = transform(orig, rows, identity, rt["sha256"])
    manifest = {
        "descriptor": desc,
        "template_sha256": digest(template),
        "identity": identity,
        "launcher": snapshot(),
        "transforms": edits,
        "staged": {f: sha(s.encode()) for f, s in values.items()},
    }
    return manifest, values


def write_stage(work, manifest, values):
    for file, txt in values.items():
        out = work / "study" / file
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("x") as f:
            f.write(txt)
    (work / "stage.json").write_text(pack(manifest) + "\n")


def role_map(c, arms, t, p):
    role = {"T": arms[t["trishul"]], "P": arms[t["pysnmp"]]}
    if PROFILES[p][2] == "F":
        role["F"] = arms[c["fixtures"]["python"]]
    return role


def allowed_roles(role):
    return all(api(a) == ("P" if r == "P" else "T") for r, a in role.items())


def assert_runtime(role, rt):
    # These specialist replay contracts compare one interpreter across all roles.
    for a in role.values():
        if "python" in a:
            x = subprocess.check_output(
                [
                    a["python"],
                    "-I",
                    "-B",
                    "-c",
                    "import pathlib,sys,hashlib; print(hashlib.sha256(pathlib.Path(sys.executable).read_bytes()).hexdigest())",
                ],
                text=True,
            ).strip()
            need(
                x == rt["sha256"], "different interpreter unsupported for fixed specialist contract"
            )
        need(not a.get("python_sha256") or a["python_sha256"] == rt["sha256"], "interpreter hash")


def invoke(argv, pattern, timeout=180, trace=None):
    """Bounded sanitized process-tree supervision, incl inherited child diagnostics."""
    regex = re.compile(pattern)
    buf = bytearray()
    excess = False
    accepted = bad = total = 0
    p = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True
    )
    deadline = time.monotonic() + timeout
    try:
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0 or not select.select([p.stdout], [], [], remain)[0]:
                raise TimeoutError("specialist deadline")
            chunk = os.read(p.stdout.fileno(), 65536)
            if not chunk:
                break
            if trace is not None and total < 65536:
                with trace.open("ab") as file:
                    file.write(chunk[: 65536 - total])
            total += len(chunk)
            for part_idx, part in enumerate(chunk.split(b"\n")):
                if len(buf) + len(part) > 4096:
                    excess = True
                if not excess:
                    buf.extend(part)
                if part_idx < chunk.count(b"\n"):
                    if excess or (
                        buf and not regex.fullmatch(buf.decode("ascii", errors="replace"))
                    ):
                        bad += 1
                    elif buf:
                        accepted += 1
                    buf.clear()
                    excess = False
        if buf or excess:
            bad += 1
        rc = p.wait(timeout=max(0.01, deadline - time.monotonic()))
        return {"exit": rc, "progress_lines": accepted, "unexpected_lines": bad, "bytes": total}
    except (TimeoutError, subprocess.TimeoutExpired):
        with suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return {"exit": None, "progress_lines": accepted, "unexpected_lines": bad, "bytes": total}
    finally:
        p.stdout.close()


PROGRESS = {
    "wide": r"place 0 block 0 [TDE]",
    "capacity": r"[0-9]+: place=0 [TP]/(?:preloaded|generated)/(?:128|4096|65536)",
    "heavy": r"smoke block(?:0 [TDE] \w+: [\d,]+ delivered| 0 complete: TDE)",
    "notification-send": r"sender placement(?:1 block1 [TDE] \w+ OK| 1, block 1, TDE complete)",
    "notification-listen": r"listener placement(?:1 block1 [TE] \w+ OK| 1, block 1, TE complete)",
    "collector": r"placement 1 trial [12] [TE] complete",
    "v3": r"placement 0 block 0 completed",
}


def command(profile, study, env, cache, raw, cpus, fixture):
    folder = PROFILES[profile][0]
    py = [sys.executable, "-B", study / folder / "run.py"]
    if profile == "v3":
        return [*py, env, fixture, raw, "--cpus", *map(str, cpus[:2]), "--smoke"]
    base = [
        *py,
        "--trishul",
        env / "T/bin/python",
        "--pysnmp",
        env / "P/bin/python",
        "--output",
        raw,
        "--cpus",
        ",".join(map(str, cpus)),
    ]
    if profile.startswith("notification"):
        return [*base, "--mode", "sender" if profile.endswith("send") else "listener", "--smoke"]
    if profile == "collector":
        base.extend(("--wheels", cache))
    if profile in ("wide", "capacity"):
        return [*base, "--smoke"]
    return [*base, "--profile", "smoke"]


def verify_stage(profile, work, manifest, original):
    desc = manifest["descriptor"]
    _, edits = transform(
        original, desc["role_lock"], "neutral-derivative-placeholder", desc["interpreter"]["sha256"]
    )
    identity = digest([desc, edits, snapshot()])
    want, pins = transform(original, desc["role_lock"], identity, desc["interpreter"]["sha256"])
    need(
        manifest["identity"] == identity
        and manifest["template_sha256"] == digest(edits)
        and manifest["launcher"] == snapshot()
        and manifest["transforms"] == pins,
        "derivative identity",
    )
    need(manifest["staged"] == {f: sha(s.encode()) for f, s in want.items()}, "staged pin")
    need(
        desc["source_anchor"]
        == (
            ANCHOR["capacity_commit"]
            if profile == "capacity"
            else (ANCHOR["wide_commit"] if profile == "wide" else ANCHOR["commit"])
        )
        and desc["profile"] == profile
        and desc["original"] == {k: sha(v.encode()) for k, v in original.items()},
        "source identity",
    )
    for f, s in want.items():
        need((work / "study" / f).read_bytes() == s.encode(), "modified staged code: " + f)
    need(desc["fixture_role"] == PROFILES[profile][2], "fixture role")
    return manifest["identity"]


def raw_path(profile, work):
    return work / ("raw.json.gz" if profile == "capacity" else "raw.json")


def oracle(profile, stage_dir, raw):
    folder = PROFILES[profile][0]
    code = """import json,sys
sys.path.insert(0,sys.argv[1])
import replay
profile=sys.argv[3]
if profile=='capacity':
 from archive import replay_stream
 cells=replay_stream(sys.argv[2],replay.replay)
 result={'cells':len(cells),'valid':sum(x['valid'] for x in cells),'admitted':sum(x['admitted'] for x in cells)}
else:
 v=json.load(open(sys.argv[2]))
if profile=='capacity':
 pass
elif profile=='wide':
 cells=replay.replay(v)
 result={'cells':len(cells),'bindings':sum(x['valid_bindings'] for x in cells),'requests':sum(x['wire_requests'] for x in cells)}
elif profile.startswith('notification'):
 result=replay.check(v)
elif profile=='v3':
 result={'workers':len(replay.validate(v,'smoke'))}
elif profile=='collector':
 result={'workers':len(replay.validate(v)['runs'])}
else:
 result=replay.validate(v)
print(json.dumps(result,sort_keys=True))
"""
    p = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, stage_dir / folder, raw, profile],
        capture_output=True,
        text=True,
        timeout=90,
        check=True,
    )
    need(not p.stderr, "specialist replay diagnostics")
    return json.loads(p.stdout)


def env_setup(profile, roles, closure, root, cache, rt):
    env = root / "study/envs"
    env.mkdir()
    # T/P/F each fresh even when fixture and candidate wheel bytes happen to be equal.
    items = []
    for r, wheels in closure.items():
        items.append(
            {
                "id": "E" if r == "P" and profile == "v3" else r,
                "wheels": wheels,
                "python_sha256": rt["sha256"],
            }
        )
    built = prepare({"participants": items}, env, cache, False)
    receipt = {}
    code = """import json,sys
sys.path.insert(0,sys.argv[1])
from install import installed
o=json.load(sys.stdin)
print(json.dumps(installed(o['participant'],o['payload']),sort_keys=True))
"""
    for a in items:
        py, payload = built[a["id"]]
        proc = subprocess.run(
            [py, "-I", "-B", "-c", code, COMMON],
            input=pack({"participant": a, "payload": payload}),
            capture_output=True,
            text=True,
            check=True,
        )
        need(not proc.stderr, "installed payload diagnostics")
        receipt[a["id"]] = json.loads(proc.stdout)
    return env, receipt


def run_one(profile, c, t, arms, root, cache, allow, cpus, fixture):
    role = role_map(c, arms, t, profile)
    status = {"trial": t["id"], "profile": profile, "roles": {r: a["id"] for r, a in role.items()}}
    if not allowed_roles(role):
        return {**status, "status": "unsupported", "reason": "public-specialist-role-not-admitted"}
    if profile == "v3" and fixture is None:
        return {**status, "status": "unsupported", "reason": "locked-net-snmp-fixture-not-provided"}
    rt = interpreter()
    assert_runtime(role, rt)
    orig = source(profile)
    rows, closure = lock(role, profile, orig, cache, allow)
    work = root / (t["id"] + "--" + profile)
    work.mkdir()
    manifest, values = stage(profile, t["id"], role, rows, orig, rt)
    write_stage(work, manifest, values)
    verify_stage(profile, work, manifest, orig)
    env, receipt = env_setup(profile, role, closure, work, cache, rt)
    need(receipt == expected_receipt(profile, closure, cache), "installed receipt mismatch")
    raw = raw_path(profile, work)
    status.update(
        {
            "derivative": manifest["identity"],
            "stage_sha256": sha((work / "stage.json").read_bytes()),
            "installed": receipt,
        }
    )
    diagnostics = invoke(
        command(profile, work / "study", env, cache, raw, cpus, fixture),
        PROGRESS[profile],
        trace=work / "diagnostic.private.txt",
    )
    status["diagnostics"] = diagnostics
    if raw.exists():
        status["raw_sha256"] = sha(raw.read_bytes())
    if diagnostics["exit"] != 0 or diagnostics["unexpected_lines"] or not raw.exists():
        return {**status, "status": "failed", "reason": "unclean-runner-or-incomplete"}
    try:
        proof = oracle(profile, work / "study", raw)
    except (ValueError, subprocess.SubprocessError):
        return {**status, "status": "mismatch", "reason": "independent-specialist-replay"}
    return {**status, "status": "verified", "proof": proof}


def expected_receipt(profile, closure, cache):
    return {
        ("E" if role == "P" and profile == "v3" else role): {
            w["package"]: [w["version"], len(files), digest(files)]
            for w in wheels
            for files in (audit_wheel(cache / w["file"], w),)
        }
        for role, wheels in closure.items()
    }


def replay(c, arms, root, cache, negative=False):
    raw = json.loads((root / "results.json").read_text())
    need(
        set(raw) == {"schema", "runs", "v3_fixture_provided"}
        and raw["schema"] == SCHEMA
        and type(raw["v3_fixture_provided"]) is bool,
        "result schema",
    )
    expected = [(t, p) for t in c["trials"] for p in t["profiles"]]
    need(
        [(r["trial"], r["profile"]) for r in raw["runs"]] == [(t["id"], p) for t, p in expected],
        "missing proof slot",
    )
    fixed = c["fixtures"]["python"]
    for (t, p), r in zip(expected, raw["runs"], strict=True):
        role = role_map(c, arms, t, p)
        need(r["roles"] == {k: v["id"] for k, v in role.items()}, "role identity")
        if PROFILES[p][2] == "F":
            need(r["roles"]["F"] == fixed, "fixed fixture changed")
        if r["status"] == "unsupported":
            need(
                (not allowed_roles(role) and r["reason"] == "public-specialist-role-not-admitted")
                or (
                    p == "v3"
                    and not raw["v3_fixture_provided"]
                    and r["reason"] == "locked-net-snmp-fixture-not-provided"
                ),
                "false exclusion",
            )
            need("raw_sha256" not in r and "proof" not in r, "invented unsupported proof")
        elif r["status"] == "verified":
            work = root / (t["id"] + "--" + p)
            manifest = json.loads((work / "stage.json").read_text())
            orig = source(p)
            for arm in role.values():
                need(
                    not arm.get("python_sha256")
                    or arm["python_sha256"] == manifest["descriptor"]["interpreter"]["sha256"],
                    "interpreter pin in replay",
                )
            rows, closure = lock(role, p, orig, cache, False)
            want, _ = stage(p, t["id"], role, rows, orig, manifest["descriptor"]["interpreter"])
            need(r["installed"] == expected_receipt(p, closure, cache), "false installed receipt")
            need(
                manifest == want and r["stage_sha256"] == sha((work / "stage.json").read_bytes()),
                "wrong derivative participants/config",
            )
            need(r["raw_sha256"] == sha(raw_path(p, work).read_bytes()), "raw identity")
            need(
                r["diagnostics"]["exit"] == r["diagnostics"]["unexpected_lines"] == 0,
                "unclean slot",
            )
            # Public proof keeps the exact transform manifest and raw, not redundant generated
            # copies of each pinned specialist script. Reconstruct them for offline replay.
            with tempfile.TemporaryDirectory() as d:
                stage_root = work
                if not (work / "study").is_dir():
                    stage_root = Path(d)
                    values, _ = transform(
                        orig, rows, r["derivative"], manifest["descriptor"]["interpreter"]["sha256"]
                    )
                    write_stage(stage_root, manifest, values)
                need(
                    r["derivative"] == verify_stage(p, stage_root, manifest, orig),
                    "transformation contents",
                )
                need(
                    r["proof"] == oracle(p, stage_root / "study", raw_path(p, work)),
                    "replay proof differs",
                )
                if negative:
                    reject_corruptions(p, stage_root / "study", raw_path(p, work), oracle)
        else:
            need(r["status"] in ("failed", "mismatch"), "unknown slot status")
    return raw["runs"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--replay", action="store_true")
    p.add_argument(
        "--negative",
        action="store_true",
        help="also reject corrupt copies of all verified raw profiles",
    )
    p.add_argument("--cpus", default=None)
    p.add_argument("--net-snmp-fixture", type=Path)
    p.add_argument(
        "--source-root",
        type=Path,
        help="relocated release specialist sources (exact pinned bytes required)",
    )
    a = p.parse_args()
    if a.source_root:
        import meta

        meta.PARENT = a.source_root.resolve()
    c, arms = config(a.config)
    root = a.work.resolve()
    cache = a.wheelhouse.resolve()
    if a.replay:
        got = replay(c, arms, root, cache, a.negative)
    else:
        cpus = list(map(int, a.cpus.split(","))) if a.cpus else sorted(os.sched_getaffinity(0))[:3]
        need(
            len(cpus) == len(set(cpus)) == 3 and set(cpus) <= os.sched_getaffinity(0),
            "three distinct CPUs",
        )
        need(not root.exists(), "new independent derivative directory")
        root.mkdir(parents=True)
        got = []
        for t in c["trials"]:
            for profile in t["profiles"]:
                try:
                    row = run_one(
                        profile, c, t, arms, root, cache, a.fetch, cpus, a.net_snmp_fixture
                    )
                except (OSError, ValueError, subprocess.SubprocessError, KeyError) as e:
                    row = {
                        "trial": t["id"],
                        "profile": profile,
                        "roles": {r: b["id"] for r, b in role_map(c, arms, t, profile).items()},
                        "status": "failed",
                        "reason": "preparation-or-execution-" + type(e).__name__.lower(),
                    }
                got.append(row)
                with (root / "results.attempt.jsonl").open("a") as ledger:
                    ledger.write(pack(row) + "\n")
        (root / "results.json").write_text(
            pack({"schema": SCHEMA, "v3_fixture_provided": bool(a.net_snmp_fixture), "runs": got})
            + "\n"
        )
    print(
        json.dumps(
            [
                {
                    "trial": r["trial"],
                    "profile": r["profile"],
                    "status": r["status"],
                    "proof": r.get("proof"),
                    "reason": r.get("reason"),
                }
                for r in got
            ],
            indent=2,
        )
    )
    raise SystemExit(2 if any(r["status"] in ("failed", "mismatch") for r in got) else 0)


if __name__ == "__main__":
    main()

# ruff: noqa: E501  # Exact pinned source substitutions.
"""Audited identity/routing-only substitutions for independently pinned specialist sources."""

from contract import need


def transform(original, role_lock, identity, python_sha):
    staged = dict(original)
    edits = []

    def replace(file, old, new, count=1):
        need(
            file in staged and staged[file].count(old) == count,
            "specialist adapter source drift: " + file,
        )
        staged[file] = staged[file].replace(old, new)
        edits.append({"file": file, "before": old, "after": new, "count": count})

    # Preserve real Git BASE/TREE constants. The new generated artifact has its own identity,
    # never a pretend Git commit. Read the environment-specific role lock.
    replace(
        "protocol.py",
        "def installed(arm):",
        f'DERIVATIVE = "{identity}"\nDERIVATIVE_PYTHON = "{python_sha}"\n\ndef installed(arm):',
    )
    replace(
        "protocol.py",
        'want = {"trishul-snmp": "0.7.4"} if arm == "T" else {"pysnmp": "7.1.38", "pyasn1": "0.6.5"}',
        """roles = {"T":"local","D":"runtime","E":"runtime","P":"runtime","F":"fixture"}
    lock = json.loads((Path(__file__).parent / "wheels.lock").read_text())
    need(hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()==DERIVATIVE_PYTHON,"derivative interpreter")
    want = {r["package"]:r["version"] for r in lock if r["role"] == roles[arm]}""",
    )
    for p in ("heavy", "notifications"):
        if p + "/run.py" not in staged:
            continue
        run = p + "/run.py"
        rep = p + "/replay.py"
        # Add distinct peer/fixture role to both old controller and old replay lock.
        for f in (run, rep):
            old = (
                '("local" if arm == "T" else "runtime")'
                if f == run
                else '("local" if a == "T" else "runtime")'
            )
            k = "arm" if f == run else "a"
            replace(
                f,
                old,
                '{"T":"local","D":"runtime","E":"runtime","P":"runtime","F":"fixture"}[' + k + "]",
            )
            replace(
                f,
                "for " + k + (" in ARMS\n" if p == "heavy" else ' in "TDE"\n'),
                "for " + k + ' in "TDEF"\n',
            )
        if p == "heavy":
            replace(
                run,
                'exe[arm], "-s"',
                '(str(HERE.parent / "envs/F/bin/python") if arm=="F" else exe[arm]), "-s"',
            )
            replace(run, 'child("fixture.py", "T",', 'child("fixture.py", "F",')
            replace(run, 'fh["packages"] == want["T"]', 'fh["packages"] == want["F"]')
            replace(rep, 'fx["packages"] == want["T"]', 'fx["packages"] == want["F"]')
            replace("heavy/fixture.py", 'installed("T")', 'installed("F")')
            replace(
                run,
                '"base": BASE,\n        "tree": TREE,',
                '"derivative": __import__("protocol").DERIVATIVE,',
            )
            replace(
                rep,
                'and d["base"] == BASE\n        and d["tree"] == TREE',
                'and d["derivative"] == __import__("protocol").DERIVATIVE',
            )
        else:
            replace(
                run,
                'a.trishul if arm == "T" else a.pysnmp',
                'HERE.parent / "envs/F/bin/python" if arm=="F" else (a.trishul if arm=="T" else a.pysnmp)',
            )
            replace(run, 'child("peer.py", "T",', 'child("peer.py", "F",')
            replace(run, 'intro["packages"] == want["T"]', 'intro["packages"] == want["F"]')
            replace(rep, 'peer["packages"] == want["T"]', 'peer["packages"] == want["F"]')
            replace("notifications/peer.py", 'base.installed("T")', 'base.installed("F")')
            replace(
                run,
                '"base": base.BASE,\n        "tree": base.TREE,',
                '"derivative": base.DERIVATIVE,',
            )
            replace(
                rep,
                'and d["base"] == base.BASE\n        and d["tree"] == base.TREE',
                'and d["derivative"] == base.DERIVATIVE',
            )
    if "collector/run.py" in staged:
        replace("collector/peer.py", 'packages("T")', 'packages("F")')
        replace(
            "collector/common.py",
            '("local" if arm == "T" else "runtime")',
            '{"T":"local","E":"runtime","F":"fixture"}[arm]',
        )
        replace("collector/common.py", '("runtime", "local")', '("runtime", "local", "fixture")')
        replace(
            "collector/run.py",
            'child(a.trishul, "peer.py",',
            'child(HERE.parent / "envs/F/bin/python", "peer.py",',
        )
        replace(
            "collector/run.py",
            '"base": b.BASE,\n        "study_anchor": "4af6a1f7f79a3da8a1d9834e056253fd31913a2d",\n        "runtime_tree": b.TREE,',
            '"derivative": b.DERIVATIVE,',
        )
        replace(
            "collector/replay.py",
            'and o["base"] == b.BASE\n        and o["study_anchor"] == "4af6a1f7f79a3da8a1d9834e056253fd31913a2d"\n        and o["runtime_tree"] == b.TREE',
            'and o["derivative"] == b.DERIVATIVE',
        )
        replace(
            "collector/replay.py",
            '("local" if a == "T" else "runtime")',
            '{"T":"local","E":"runtime","F":"fixture"}[a]',
        )
        replace("collector/replay.py", 'for a in ("T", "E")', 'for a in ("T", "E", "F")')
        replace("collector/replay.py", '("peer", "T", f)', '("peer", "F", f)')
    if "responder-capacity/run.py" in staged:
        run = "responder-capacity/run.py"
        rep = "responder-capacity/replay.py"
        replace(
            run,
            "client = Child(\n                                a.trishul,",
            'client = Child(\n                                HERE.parent / "envs/F/bin/python",',
        )
        replace(
            run,
            'header_check(pollready["header"], c, "T")',
            'header_check(pollready["header"], c, "F")',
        )
        replace(
            rep,
            'header_check(trial["client"]["header"], client_cpu, "T")',
            'header_check(trial["client"]["header"], client_cpu, "F")',
        )
        replace("responder-capacity/worker.py", 'h = header(cpu, "T")', 'h = header(cpu, "F")')
        replace(
            run,
            '"profile": "responder-capacity",',
            '"profile": "responder-capacity",\n        "derivative": p.DERIVATIVE,',
        )
        replace(
            rep,
            'data["revision"] == 1',
            'data["revision"] == 1 and data["derivative"] == p.DERIVATIVE',
        )
    if "v3/run.py" in staged:
        replace(
            "v3/run.py",
            '"source": BASE,\n        "tree": TREE,',
            '"derivative": __import__("protocol").DERIVATIVE,',
        )
        replace(
            "v3/replay.py",
            'and obj["source"] == BASE\n        and obj["tree"] == TREE',
            'and obj["derivative"] == __import__("protocol").DERIVATIVE',
        )
        # The independent net-snmp fixture and optional dependency lock are untouched.
        # No fixture Python package is included in the v3 role lock.
    if "wide-table/run.py" in staged or "responder-capacity/run.py" in staged:
        repl = "responder-capacity/support.py"
        replace(
            repl,
            'role = "local" if arm == "T" else "runtime"',
            'role = {"T":"local","D":"runtime","E":"runtime","P":"runtime","F":"fixture"}[arm]',
            2,
        )
        replace(repl, 'p.installed("T" if arm == "T" else "E")', "p.installed(arm)")
    if "wide-table/run.py" in staged:
        run = "wide-table/run.py"
        rep = "wide-table/replay.py"
        replace(run, "fixed = Child(a.trishul,", 'fixed = Child(HERE.parent / "envs/F/bin/python",')
        replace(
            run, 'header_check(ready["header"], f, "T")', 'header_check(ready["header"], f, "F")'
        )
        replace(
            rep,
            'header_check(place["fixture"]["header"], f, "T")',
            'header_check(place["fixture"]["header"], f, "F")',
        )
        replace("wide-table/worker.py", 'h = header(cpu, "T")', 'h = header(cpu, "F")')
        replace(
            run,
            '"profile": "wide-sparse-table",',
            '"profile": "wide-sparse-table",\n        "derivative": p.DERIVATIVE,',
        )
        replace(
            rep,
            'data["revision"] == 1',
            'data["revision"] == 1 and data["derivative"] == p.DERIVATIVE',
        )
    import json

    staged["wheels.lock"] = json.dumps(role_lock, sort_keys=True, indent=2) + "\n"
    edits.append({"file": "wheels.lock", "replacement": "generated-exact-role-lock"})
    return staged, edits

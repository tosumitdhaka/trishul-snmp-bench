"""Offline real-record regression checks of the public registry and compact evidence."""

import copy
import csv
import gzip
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
COMMON = ROOT / "docs/benchmarks/common-harness"
RELEASE = ROOT / "docs/benchmarks/trishul-snmp-0.7.4"
EV = RELEASE / "neutral-v2"
NEUTRAL = RELEASE / "neutral-comparison"
sys.path[:0] = [str(COMMON / "v2"), str(COMMON / "specialists"), str(NEUTRAL)]
import guarded  # noqa: E402
import integrity  # noqa: E402
import launch  # noqa: E402
from compact import canonical, restore, sha  # noqa: E402
from meta import source  # noqa: E402
from patch import transform  # noqa: E402
from regression import mutate_two  # noqa: E402


def get(path):
    return json.loads(path.read_bytes())


def cli(*args):
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "bench.py"), "tsnmp", *map(str, args)],
        cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=False,
    )


class Operators(unittest.TestCase):
    def test_dispatch_bad_arguments_and_no_setup(self):
        for action in ("install", "legacy-run", "legacy-replay", "legacy-report", "specialist",
                       "v2", "matched", "summary", "restore"):
            with self.subTest(action=action):
                self.assertNotEqual(cli(action, "--bogus-argument").returncode, 0)
        self.assertNotEqual(cli("install", "--help").returncode, 0)
        self.assertIn(b"Guarded legacy collection", cli("legacy-run", "--help").stdout)
        self.assertIn(b"integrity.py", cli("specialist", "--help").stdout)
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            lock = get(EV / "wheels.json")
            lock["trishul-0.7.4"]["backend"] = "unregistered-vendor"
            bad = folder / "bad-lock.json"
            bad.write_bytes(canonical(lock))
            for action in ("run", "v2"):
                new = folder / action
                wheelhouse = folder / "must-not-create"
                r = cli(action, *(["run"] if action == "v2" else []), EV/"functional-plan.json", bad, new,
                        "--wheelhouse", wheelhouse)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"unregistered backend", r.stderr)
                self.assertFalse(new.exists())
                self.assertFalse(wheelhouse.exists())
            self.assertEqual({p.name for p in folder.iterdir()}, {"bad-lock.json"})
            config = get(COMMON / "example.json")
            participant = config["participants"][0]
            config["participants"] = [
                {**participant, "id": f"arm-{i}", "adapter":str(COMMON/"adapters/trishul.py")}
                for i in range(32)
            ]
            config["placements"] = 2
            cfg = folder / "large.json"
            cfg.write_bytes(canonical(config))
            r = cli("legacy-run", cfg, "--estimate-only")
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertEqual(json.loads(r.stdout)["jobs"], 2176)
            r = cli("legacy-run", cfg, "--wheelhouse", folder/"never",
                    "--out", folder/"never.json")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(b"in-memory legacy", r.stderr)
            self.assertFalse((folder/"never").exists())
            self.assertFalse((folder/"never.json").exists())

    def test_plan_kind_and_index_admission(self):
        lock = get(EV / "wheels.json")
        for name, n in (("functional", 17), ("calibration", 2), ("fixed", 84)):
            plan = get(EV / (name + "-plan.json"))
            self.assertEqual(len(guarded.settings(plan, lock)["slots"]), n)
        actual = get(EV / "fixed-plan.json")
        mutations = (
            ("all-unknown", "unregistered slot kind", lambda s: [x.update(kind="anything") for x in s]),
            ("bool-block", "invalid block index", lambda s: s[0].update(block=False)),
            ("bool-placement", "invalid placement index", lambda s: s[0].update(placement=False)),
            ("range-block", "invalid block index", lambda s: s[0].update(block=4)),
            ("range-placement", "invalid placement index", lambda s: s[0].update(placement=2)),
            ("mixed-functional", "mixed functional/calibration/timed kinds", lambda s: s[0].update(kind="functional")),
            ("mixed-calibration", "mixed functional/calibration/timed kinds", lambda s: s[0].update(kind="calibration")),
        )
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, reason, mutate in mutations:
                with self.subTest(name=name):
                    bad = copy.deepcopy(actual)
                    mutate(bad["slots"])
                    plan = root / (name + ".json")
                    plan.write_bytes(canonical(bad))
                    for action in ("run", "v2"):
                        new = root / (name + "-" + action)
                        cache = root / "must-not-create"
                        r = cli(action, *(["run"] if action == "v2" else []), plan,
                                EV / "wheels.json", new, "--wheelhouse", cache)
                        self.assertNotEqual(r.returncode, 0)
                        self.assertIn(reason.encode(), r.stderr)
                        self.assertFalse(new.exists())
                        self.assertFalse(cache.exists())
            self.assertEqual({p.name for p in root.iterdir()}, {n+".json" for n,_,_ in mutations})

    def test_compact_cli_and_strict_legacy_replay(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d)/"raw.json"
            r = cli("restore", NEUTRAL/"evidence/six-arm/manifest.json", raw)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sha(raw.read_bytes()), "c9a5adfdd5e26e3656d8960a73a12125314cc6faa4d8e2949ca69050b9834f06")
            r = cli("legacy-replay", COMMON/"example.json", raw)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["nested_batches"], 88)
            r = cli("legacy-report", COMMON/"example.json", raw)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, (NEUTRAL/"demo.csv").read_bytes())
            v = get(raw)
            next(c for j in v["jobs"] for c in j["cells"] if c["batch"])["batch"]["ns"][1]=1
            raw.write_bytes(canonical(v))
            for action in ("legacy-replay", "legacy-report"):
                r = cli(action, COMMON/"example.json", raw)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"call CPU outside containing batch", r.stderr)

    def test_capacity_real_consistent_invalids_through_wrapper(self):
        for name in ("released--capacity", "candidate--capacity"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                actual = RELEASE/"specialist-version-smoke/first-attempt"/name
                manifest = get(actual/"stage.json")
                desc=manifest["descriptor"]
                values, edits=transform(source("capacity", RELEASE), desc["role_lock"],
                                        manifest["identity"],desc["interpreter"]["sha256"])
                self.assertEqual(edits,manifest["transforms"])
                self.assertEqual({n:sha(t.encode()) for n,t in values.items()},manifest["staged"])
                root=Path(d)
                for n,t in values.items():
                    f=root/n; f.parent.mkdir(parents=True,exist_ok=True); f.write_text(t)
                orig=root/"actual.gz"
                with gzip.GzipFile(filename=str(orig), mode="wb",mtime=0) as f:
                    f.write((actual/"raw.archive.jsonl").read_bytes())
                bad=root/"mutant.gz"
                mutate_two(orig,bad)
                old=launch.oracle
                self.assertEqual(old("capacity",root,orig),{"cells":36,"admitted":984,"valid":984})
                self.assertEqual(old("capacity",root,bad),{"cells":36,"admitted":984,"valid":982})

                def exercise():
                    self.assertEqual(launch.oracle("capacity",root,orig),
                                     {"cells":36,"admitted":984,"valid":984})
                    with self.assertRaisesRegex(ValueError,"functional capacity"):
                        launch.oracle("capacity",root,bad)

                try:
                    with patch.object(launch,"main",exercise):
                        integrity.specialists()
                finally:
                    launch.oracle=old

    def test_actual_matched_cli_and_row_mutations(self):
        plan=get(EV/"fixed-plan.json")
        lock=get(EV/"wheels.json")
        with tempfile.TemporaryDirectory() as d:
            paired=Path(d)/"paired.json"; table=Path(d)/"table.csv"
            r=cli("matched",EV/"fixed-plan.json",EV/"wheels.json",EV/"matched-run",paired,table)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(paired.read_bytes(),(EV/"paired.json").read_bytes())
            self.assertEqual(table.read_bytes(),(EV/"matched.csv").read_bytes())
            with table.open(newline="") as f:
                rows=list(csv.DictReader(f))
        for row in rows:
            for k in ("placement","block","completions","batches"):
                row[k]=int(row[k])
        guarded.matched_rows(rows,plan)
        first=next(i for i,r in enumerate(rows) if r["kind"]=="control")
        for field,value in (("arm","trishul-0.7.3"),("capture","immediate"),("kind","other"),
                            ("batches",7),("completions",3999),("topology","per-task")):
            with self.subTest(field=field):
                bad=copy.deepcopy(rows); bad[first][field]=value
                with self.assertRaises(ValueError): guarded.matched_rows(bad,plan)
                if field in plan["slots"][first]:
                    altered=copy.deepcopy(plan); altered["slots"][first][field]=value
                    with self.assertRaises(ValueError): guarded.settings(altered,lock)
        bad=copy.deepcopy(rows); bad[first+1],bad[first+2]=bad[first+2],bad[first+1]
        changed=copy.deepcopy(plan)
        changed["slots"][first+1],changed["slots"][first+2]=changed["slots"][first+2],changed["slots"][first+1]
        with self.assertRaises(ValueError): guarded.matched_rows(bad,changed)
        with self.assertRaises(ValueError): guarded.settings(changed,lock)


class CompactNegatives(unittest.TestCase):
    def test_real_compact_schema_hash_and_bounds_mutations(self):
        src=NEUTRAL/"evidence/two-arm"
        for kind in ("missing","shard-order","wrong-shard","digest","duplicate-digest",
                     "column","duplicate-column","constant","row-width","overflow","tamper","bytes"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                root=Path(d)/"e"; shutil.copytree(src,root)
                map_path=root/"compact.json"; m=get(map_path)
                part=root/m["parts"][0]["file"]
                if kind=="missing":
                    part.unlink()
                elif kind=="shard-order":
                    m["parts"][0]["original"]="part-0002.jsonl"
                elif kind=="wrong-shard":
                    m["parts"][0]["file"]="other.columns.jsonl"
                elif kind=="digest":
                    m["result_sha256_dictionary"][0]="0"*64
                elif kind=="duplicate-digest":
                    m["result_sha256_dictionary"].append(m["result_sha256_dictionary"][0])
                elif kind=="bytes":
                    part.write_bytes(b" "*240001)
                else:
                    entries=[json.loads(line) for line in part.read_bytes().splitlines()]
                    t=next(x for x in entries if x[0]=="samples-table" and x[2])
                    if kind=="column": t[2][0]="unknown"
                    elif kind=="duplicate-column": t[2].append(t[2][0])
                    elif kind=="constant": t[1]["rows"]=-1
                    elif kind=="row-width": t[3][0].append(1)
                    elif kind=="overflow": t[3]=[t[3][0]]*13
                    elif kind=="tamper":
                        # A validly shaped alternate clock, resealed compact file, must still
                        # fail original immutable part identity.
                        k=t[2].index("ns") if "ns" in t[2] else None
                        if k is None: t[1]["ns"][0]+=1
                        else: t[3][0][k][0]+=1
                    data=b"".join(map(canonical,entries)); part.write_bytes(data)
                    m["parts"][0].update(bytes=len(data),sha256=sha(data))
                map_path.write_bytes(canonical(m))
                result=Path(d)/"new.json"
                with self.assertRaises((ValueError,OSError,KeyError)):
                    restore(root/"manifest.json",result)
                self.assertFalse(result.exists())
        with tempfile.TemporaryDirectory() as d:
            result=Path(d)/"exists";result.write_bytes(b"retain")
            with self.assertRaises(ValueError):
                restore(src/"manifest.json",result)
            self.assertEqual(result.read_bytes(),b"retain")


if __name__=="__main__":
    unittest.main()

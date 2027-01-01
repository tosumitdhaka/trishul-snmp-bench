"""Execute plans serially. Trusted suite code is selected only by the manifest."""
from contextlib import nullcontext
import importlib.util
from pathlib import Path
import tempfile

from .common import LIMIT, digest, encode, need, protocol, read
from .identity import inspect, keys, resolved
from .manifest import load


class Exclusion(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def hooks():
    if importlib.util.find_spec("core.controls") and importlib.util.find_spec("core.proof"):
        from . import controls, proof
        return controls, proof
    return None, None


def suite_module(desc):
    spec = importlib.util.spec_from_file_location("_harness_suite", desc["entry"])
    mod = importlib.util.module_from_spec(spec)
    exec(compile(Path(desc["entry"]).read_bytes(), desc["entry"], "exec"), mod.__dict__)
    return mod


def response(argv, op, profile, context, subject, origin):
    r = protocol(argv, {"protocol":1, "op":op, "profile":profile, "context":context})
    keys(r, ["protocol","status","identity","observed","reason"])
    need(type(r["protocol"]) is int and r["protocol"] == 1 and
         isinstance(r["reason"], str) and isinstance(r["observed"], dict), "invalid participant reply")
    if r["status"] in {"unsupported","unavailable","error"}:
        raise Exclusion(r["status"], "adapter reported " + r["status"] + " during " + op)
    need(r["status"] == "ok" and not r["reason"], "invalid success reply")
    actual = r["identity"]
    keys(actual, [*subject.keys(), "origin"])
    if (any(actual[k] != subject[k] for k in subject) or
            not isinstance(actual["origin"], str) or Path(actual["origin"]).resolve() != Path(origin)):
        raise Exclusion("mismatch", "participant identity differs from independent installation check")
    return r["observed"]


def execute(a, adapter, ident, base, suite, profile, policy, controls):
    empty = {k:{} for k in ("raw","proof","fixture","metrics","controls")}
    slot = {"id":a["id"],"arm":a["id"],"identity":ident}
    try:
        if profile["id"] not in adapter["capabilities"]:
            raise Exclusion("unsupported", "profile absent from this adapter descriptor")
        if not controls and policy["mode"] != "functional":
            raise Exclusion("blocked", "controlled execution requires evidence module")
        with tempfile.TemporaryDirectory() as tmp:
            wd = Path(tmp)
            ctx = lambda: controls.slot(policy) if controls else nullcontext()
            def wrap(argv, role):
                # Ordinary functional preflight has no consumed control observations.
                if controls and (policy["mode"] == "controlled" or role == "run"):
                    return controls.wrap(argv, policy, wd/role)
                return argv
            with ctx():
                lock, origin = inspect(a["identity"],base,lambda argv:wrap(argv,"inspection"))
                argv = [str(resolved(base, lock["runtime"])), *adapter["argv"][1:]]
                if "packages" in lock:
                    subj = {k:lock["packages"][0][k] for k in ("distribution","version","module")}
                else:
                    subj = {k:lock["executable"][k] for k in ("name","version")}
                if adapter["interface"] == "python-native-binding":
                    need(Path(origin).suffix in (".so",".pyd",".dylib"), "native module lock required")
                response(wrap(argv,"probe"), "probe", profile, {}, subj, origin)
            with ctx() as obs:
                with suite.prepare(profile,wd) as session:
                    if obs and hasattr(obs,"mark"):
                        obs.mark("fixture_ready")
                    raw = response(wrap(argv,"run"),"run",profile,session.context,subj,origin)
                    if obs and hasattr(obs,"mark"):
                        obs.mark("participant_returned")
                    fixture = session.finish()
                metrics = obs.metrics() if obs else {}
                observed = obs.observations([wd/"run"]) if obs else {}
            normalized = suite.verify(profile, fixture, raw)
            need(isinstance(normalized,dict) and normalized, "missing independent suite proof")
            return dict(slot,status=policy["mode"]+"_ok",reason="",raw=raw,fixture=fixture,
                        proof=normalized,metrics=metrics,controls=observed)
    except Exclusion as ex:
        return dict(slot,**empty,status=ex.status,reason=str(ex))
    except FileNotFoundError:
        return dict(slot,**empty,status="unavailable",reason="required local material missing")
    except (ValueError, OSError, KeyError, RuntimeError, TypeError) as ex:
        # Do not put potentially sensitive third-party stdout/errors/paths in receipts.
        msg = str(ex)
        ctrl = "limit" in msg or "CPU" in msg or "controlled mode" in msg
        return dict(slot,**empty,status="blocked" if ctrl else "mismatch",
                    reason="control not verified" if ctrl else "material, result or fixture verification failed")


def dispatch(args):
    data, base, profile, d, policy, arms = load(args.file)
    plan_hash = digest(data)
    suite = suite_module(d)
    controls, proof = hooks()
    if args.cmd == "replay":
        need(proof, "strict replay requires evidence module")
        return proof.replay(read(args.receipt), plan_hash, data["slots"],
                            lambda row:suite.verify(profile,row["fixture"],row["raw"]),policy)
    need(not args.out.exists(), "receipt destination already exists")
    slots = [execute(a,adapter,ident,base,suite,profile,policy,controls) for a,adapter,ident in arms]
    result = (proof.receipt(plan_hash, slots) if proof else
              {"schema":"functional-preview","plan_sha256":plan_hash,"slots":slots})
    payload = encode(result) + b"\n"
    need(len(payload) <= LIMIT, "receipt exceeds supported replay limit")
    with args.out.open("xb") as output:
        output.write(payload)
    return {"slots":len(slots), "status":[[r["id"],r["status"]] for r in slots],
            "receipt_sha256":__import__("hashlib").sha256(payload).hexdigest()}

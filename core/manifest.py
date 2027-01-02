"""Resolve explicit trusted descriptors only; no auto-discovery or network."""
from pathlib import Path

from .cohort import infer_cohort, validate_cohort
from .common import filehash, need, read
from .controls import policy_mode
from .identity import keys, public, resolved, shape


def strings(items):
    return isinstance(items, list) and all(isinstance(s, str) and s for s in items)


def descriptor(path, suite):
    data = read(path)
    fields = ["id", "protocol", "capabilities"] + (["entry"] if suite else ["argv", "interface"])
    optional = ["files"] if suite else ["files", "cohort", "value_contract", "runtime"]
    keys(data, fields, optional)
    need(type(data["protocol"]) is int and data["protocol"] == 1, "unknown descriptor protocol")
    caps = data["capabilities"]
    need(isinstance(data["id"], str) and data["id"] and strings(caps) and len(caps)==len(set(caps)),
         "invalid descriptor/capability declaration")
    if "cohort" in data:
        validate_cohort(data["cohort"])
    if "value_contract" in data:
        need(data["value_contract"] in ("typed", "values"), "invalid value_contract")
    if "runtime" in data:
        need(data["runtime"] in ("pure-python", "pyo3", "rust-native", "cli"), "invalid runtime")
    files = data.get("files", [])
    need(strings(files), "invalid files list")
    if suite:
        helper_files = sorted(
            f.name for f in path.parent.glob("*.py")
            if f.is_file() and f.name != data["entry"] and f.name not in files
        )
        paths = [data["entry"], *files, *helper_files]
        data["entry"] = str(resolved(path.parent, data["entry"]))
    else:
        argv = data["argv"]
        need(strings(argv) and argv and argv[0] == "{runtime}" and argv.count("{runtime}") == 1,
             "invalid participant argv")
        if data["interface"] == "native-executable":
            paths = list(files)
            i = next((i for i, t in enumerate(argv[1:], 1) if t.endswith(".py")), None)
            if i is not None:
                need(all(t in ("-I", "-B") for t in argv[1:i]) and "-I" in argv[1:i],
                     "require isolated Python adapter file")
                paths = [argv[i], *paths]
                argv[i] = str(resolved(path.parent, argv[i]))
            return data, {"descriptor": filehash(path), "files":
                          [(p, filehash(resolved(path.parent, p))) for p in paths]}
        need(data["interface"] in ("python-api", "python-native-binding"), "unsupported adapter ABI")
        # This runner owns the Python/FFI launch boundary; other ABIs require a driver.
        i = next((i for i,t in enumerate(argv[1:], 1) if t.endswith(".py")), None)
        need(i is not None and all(t in ("-I", "-B") for t in argv[1:i])
             and "-I" in argv[1:i], "require isolated Python adapter file")
        paths = [argv[i], *files]
        argv[i] = str(resolved(path.parent, argv[i]))
    return data, {"descriptor": filehash(path), "files":
                  [(p, filehash(resolved(path.parent, p))) for p in paths]}


def load(source):
    path = Path(source).absolute()
    base = path.parent
    data = read(path)
    keys(data, ["schema", "profile", "controls", "arms"], ["inputs", "required_arms"])
    need(type(data["schema"]) is int and data["schema"] == 1, "unknown manifest schema")
    keys(data["profile"], ["suite", "id", "params", "oracle"])
    profile = dict(data["profile"])
    need(isinstance(profile["id"], str) and profile["id"] and isinstance(profile["params"], dict),
         "invalid profile")
    controls = data["controls"]
    policy_mode(controls)
    suite_path = resolved(base, profile["suite"])
    suite, suite_pin = descriptor(suite_path, True)
    need(profile["id"] in suite["capabilities"], "unknown suite capability")
    oracle = resolved(base, profile["oracle"])
    profile.update(suite=str(suite_path), oracle=str(oracle))
    inputs = data.get("inputs", [])
    need(isinstance(inputs, list), "inputs must be an array")
    pins = []
    for i in inputs:
        keys(i, ["path","sha256"])
        need(filehash(resolved(base, i["path"])) == i["sha256"], "input hash mismatch")
        pins.append(i)
    need(isinstance(data["arms"], list) and data["arms"], "no arms")
    raw_required = data.get("required_arms")
    required_set: set[str] = set()
    if raw_required is not None:
        need(strings(raw_required) and len(raw_required) == len(set(raw_required)),
             "required_arms must be a list of unique non-empty arm ids")
        required_set = set(raw_required)
    slots, arms, ids = [], [], set()
    for a in data["arms"]:
        keys(a, ["id","adapter","identity"], ["cohort", "required"])
        label = a["id"]
        need(isinstance(label, str) and label and label not in ids, "duplicate/empty arm id")
        if "required" in a:
            need(type(a["required"]) is bool, "arm.required must be boolean")
            if a["required"]:
                required_set.add(label)
        ids.add(label)
        desc, lock = descriptor(resolved(base, a["adapter"]), False)
        if "cohort" in a:
            cohort = validate_cohort(a["cohort"])
        elif "cohort" in desc:
            cohort = desc["cohort"]
        else:
            cohort = infer_cohort(suite["id"], desc["interface"], profile["id"])
        shape(a["identity"])
        need(("executable" in a["identity"]) == (desc["interface"] == "native-executable"),
             "execution boundary differs from identity lock")
        ident = public(a["identity"], desc["interface"])
        slot_entry = {"id":label,"arm":label,"identity":ident,"adapter":lock,
                      "eligible":profile["id"] in desc["capabilities"],"cohort":cohort}
        if label in required_set:
            slot_entry["required"] = True
        slots.append(slot_entry)
        arms.append((a, desc, ident))
    need(required_set <= ids, "required_arms references unknown arm id")
    core = Path(__file__).resolve().parent
    core_files = sorted(p for p in core.glob("*.py") if p.is_file())
    need(core_files, "core directory has no Python modules")
    sources = [core.parent/"bench.py", *core_files]
    code = {p.name:filehash(p) for p in sources if p.is_file()}
    info = {"schema":1,"controller":code,"manifest_sha256":filehash(path),"suite":suite_pin,
            "oracle_sha256":filehash(oracle),"inputs":pins,"slots":slots}
    if required_set:
        info["required_arms"] = sorted(required_set)
    return info, base, profile, suite, controls, arms

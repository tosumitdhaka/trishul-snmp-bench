"""Material locks and an independent check in the selected interpreter."""
from copy import deepcopy
from pathlib import Path
import re
from .common import digest, filehash, need, protocol

HERE = Path(__file__).resolve().parent
HEX = re.compile(r"[0-9a-f]{64}\Z")


def resolved(base, path):
    need(isinstance(path, str) and path and "\0" not in path, "invalid local path")
    # Keep virtualenv executable symlinks intact; resolving them selects base Python.
    return (base / path).absolute()


def keys(data, required, optional=()):
    need(isinstance(data, dict) and set(required) <= data.keys()
         and data.keys() <= set(required) | set(optional), "invalid fields")


def shape(data, complete=True):
    if isinstance(data, dict) and "executable" in data:
        keys(data, ["runtime","executable"], ["runtime_sha256"])
        e = data["executable"]
        keys(e, ["name","version","version_args"])
        need(all(isinstance(e[k],str) and e[k] for k in ("name","version")) and
             isinstance(e["version_args"],list) and e["version_args"] and
             all(isinstance(x,str) for x in e["version_args"]), "invalid executable identity")
        if complete or "runtime_sha256" in data:
            need(isinstance(data.get("runtime_sha256"), str) and HEX.fullmatch(data["runtime_sha256"]),
                 "invalid executable digest")
        return
    keys(data, ["runtime", "packages"], ["runtime_sha256", "environment_sha256"])
    need(isinstance(data["packages"], list) and data["packages"], "no locked packages")
    found = set()
    for p in data["packages"]:
        keys(p, ["distribution", "module"], ["modules", "wheel", "version", "tree_sha256"])
        need(isinstance(p["distribution"], str) and p["distribution"], "invalid distribution")
        norm = re.sub("[-_.]+", "-", p["distribution"]).lower()
        need(norm not in found, "duplicate distribution")
        found.add(norm)
        mods = [p["module"], *p.get("modules", [])]
        need(isinstance(p.get("modules", []), list) and all(isinstance(s, str) and
             all(a.isidentifier() for a in s.split(".")) for s in mods) and
             len(set(mods)) == len(mods), "invalid module list")
        if complete or "version" in p:
            need(isinstance(p.get("version"), str) and p["version"], "missing version")
        if "wheel" in p:
            keys(p["wheel"], ["path"], ["sha256"])
    for obj, attrs in [(data, ["runtime_sha256", "environment_sha256"])] + [
        (p, ["tree_sha256"]) for p in data["packages"]] + [
        (p["wheel"], ["sha256"]) for p in data["packages"] if "wheel" in p]:
        for field in attrs:
            if complete or field in obj:
                need(isinstance(obj.get(field), str) and HEX.fullmatch(obj[field]), "invalid digest")


def inspect(lock, base, wrap=lambda x: x):
    """Return the completed portable lock and private facts used for the live probe."""
    shape(lock, False)
    result = deepcopy(lock)
    runtime = resolved(base, result["runtime"])
    def bind(obj, k, actual):
        need(k not in obj or obj[k] == actual, "identity mismatch: " + k)
        obj[k] = actual
    bind(result, "runtime_sha256", filehash(runtime))
    if "executable" in result:
        e = result["executable"]
        with runtime.open("rb") as f:
            need(f.read(4) == b"\x7fELF", "native-executable requires ELF binary on this host")
        info = protocol(wrap([str(runtime),*e["version_args"]]), {})
        need(info == {"name":e["name"], "version":e["version"]}, "executable version mismatch")
        return result, str(runtime.resolve())
    items = deepcopy(result["packages"])
    for item, orig in zip(items, result["packages"]):
        if "wheel" in item:
            wheel = resolved(base, item["wheel"]["path"])
            bind(orig["wheel"], "sha256", filehash(wheel))
            item["wheel"]["path"] = str(wheel)
    facts = protocol(wrap([str(runtime), "-I", "-B", str(HERE / "attest.py")]), items)
    need("error" not in facts, "installed materials cannot be attested: " +
         facts.get("error", "").split(":", 1)[0])
    bind(result, "environment_sha256", facts["environment_sha256"])
    for item, actual in zip(result["packages"], facts["packages"], strict=True):
        for k in ("version", "tree_sha256"):
            bind(item, k, actual[k])
    shape(result)
    return result, facts["packages"][0]["origins"][items[0]["module"]]


def public(lock, interface):
    slim = deepcopy(lock)
    slim.pop("runtime")
    for p in slim.get("packages", []):
        if "wheel" in p:
            p["wheel"].pop("path")
    return {"interface": interface, "lock_sha256": digest(slim)}

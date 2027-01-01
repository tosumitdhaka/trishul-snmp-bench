"""Material locks and an independent check in the selected interpreter."""
from copy import deepcopy
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
from .common import LIMIT, digest, filehash, need, protocol

HERE = Path(__file__).resolve().parent
HEX = re.compile(r"[0-9a-f]{64}\Z")
VERSION_MODES = ("json", "regex", "wrapper")


def resolved(base, path):
    need(isinstance(path, str) and path and "\0" not in path, "invalid local path")
    # Keep virtualenv executable symlinks intact; resolving them selects base Python.
    return (base / path).absolute()


def keys(data, required, optional=()):
    need(isinstance(data, dict) and set(required) <= data.keys()
         and data.keys() <= set(required) | set(optional), "invalid fields")


def _validate_build(build):
    keys(build, [], ["source_vcs_rev", "lockfile_sha256", "compiler", "features", "linked_libs"])
    for str_field in ("source_vcs_rev", "compiler"):
        if str_field in build:
            need(isinstance(build[str_field], str) and build[str_field],
                 f"invalid build {str_field}")
    if "lockfile_sha256" in build:
        need(isinstance(build["lockfile_sha256"], str) and HEX.fullmatch(build["lockfile_sha256"]),
             "invalid build lockfile_sha256")
    if "features" in build:
        feats = build["features"]
        need(isinstance(feats, list) and all(isinstance(f, str) and f for f in feats)
             and feats == sorted(set(feats)), "invalid build features")
    if "linked_libs" in build:
        libs = build["linked_libs"]
        need(isinstance(libs, dict), "invalid build linked_libs")
        for lib_path, lib_hash in libs.items():
            need(isinstance(lib_path, str) and lib_path and "\0" not in lib_path,
                 "invalid linked_libs path")
            need(isinstance(lib_hash, str) and HEX.fullmatch(lib_hash),
                 "invalid linked_libs digest")


def shape(data, complete=True):
    if isinstance(data, dict) and "executable" in data:
        keys(data, ["runtime", "executable"], ["runtime_sha256"])
        e = data["executable"]
        keys(e, ["name", "version", "version_args"],
             ["version_mode", "version_regex", "target", "target_sha256", "build"])
        need(all(isinstance(e[k], str) and e[k] for k in ("name", "version")) and
             isinstance(e["version_args"], list) and e["version_args"] and
             all(isinstance(x, str) for x in e["version_args"]), "invalid executable identity")
        mode = e.get("version_mode", "json")
        need(mode in VERSION_MODES, "invalid version_mode")
        if mode == "json":
            need("version_regex" not in e and "target" not in e and "target_sha256" not in e,
                 "unexpected fields for version_mode json")
        elif mode == "regex":
            need("target" not in e and "target_sha256" not in e,
                 "unexpected fields for version_mode regex")
            pattern = e.get("version_regex")
            need(isinstance(pattern, str) and pattern, "missing version_regex")
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise ValueError("invalid version_regex") from exc
            need("version" in compiled.groupindex, "version_regex must define (?P<version>...)")
        elif mode == "wrapper":
            need("version_regex" not in e, "unexpected version_regex for version_mode wrapper")
            need(isinstance(e.get("target"), str) and e["target"] and "\0" not in e["target"],
                 "invalid wrapper target")
            if complete or "target_sha256" in e:
                need(isinstance(e.get("target_sha256"), str) and HEX.fullmatch(e["target_sha256"]),
                     "invalid target digest")
        if "build" in e:
            _validate_build(e["build"])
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


def _check_regex_version(argv, pattern, expected, timeout=25):
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "SYSTEMROOT") if k in os.environ}
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env, start_new_session=True) as proc:
        try:
            end = time.monotonic() + timeout
            buf = {proc.stdout: bytearray(), proc.stderr: bytearray()}
            with selectors.DefaultSelector() as sel:
                for stream in buf:
                    sel.register(stream, selectors.EVENT_READ)
                while sel.get_map():
                    remaining = end - time.monotonic()
                    need(remaining > 0, "participant timed out")
                    for key, _ in sel.select(remaining):
                        part = os.read(key.fd, 65536)
                        if not part:
                            sel.unregister(key.fileobj)
                        buf[key.fileobj].extend(part)
                        need(len(buf[key.fileobj]) <= LIMIT, "participant output limit")
            proc.wait(max(0, end - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise ValueError("participant timed out") from exc
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    combined = buf[proc.stdout].decode("utf-8", errors="replace") + buf[proc.stderr].decode("utf-8", errors="replace")
    match = re.search(pattern, combined)
    need(match is not None and match.group("version") == expected, "executable version mismatch")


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
        mode = e.get("version_mode", "json")
        if "build" in e and "linked_libs" in e["build"]:
            for lib_path, expected_hash in e["build"]["linked_libs"].items():
                actual_hash = filehash(resolved(base, lib_path))
                need(actual_hash == expected_hash, f"identity mismatch: linked_libs {lib_path}")
        if mode == "json":
            with runtime.open("rb") as f:
                need(f.read(4) == b"\x7fELF", "native-executable requires ELF binary on this host")
            info = protocol(wrap([str(runtime), *e["version_args"]]), {})
            need(info == {"name": e["name"], "version": e["version"]}, "executable version mismatch")
        elif mode == "regex":
            _check_regex_version(wrap([str(runtime), *e["version_args"]]), e["version_regex"], e["version"])
        elif mode == "wrapper":
            target = resolved(base, e["target"])
            bind(e, "target_sha256", filehash(target))
            info = protocol(wrap([str(runtime), *e["version_args"]]), {})
            need(info == {"name": e["name"], "version": e["version"]}, "executable version mismatch")
        shape(result)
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
    exe = slim.get("executable")
    if isinstance(exe, dict):
        if "target" in exe:
            exe["target"] = Path(exe["target"]).name
        build = exe.get("build")
        if isinstance(build, dict) and "linked_libs" in build:
            build["linked_libs"] = {
                Path(k).name: v for k, v in sorted(build["linked_libs"].items())
            }
    for p in slim.get("packages", []):
        if "wheel" in p:
            p["wheel"].pop("path")
    return {"interface": interface, "lock_sha256": digest(slim)}

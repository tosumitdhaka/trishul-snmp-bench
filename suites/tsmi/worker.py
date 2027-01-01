"""One fresh real compiler invocation in a pre-restricted runtime environment."""
import asyncio
import importlib
import json
import sys
from pathlib import Path

from runtime import HERE, MODULES, TARGET, clock, elapsed, installed, need, negative_cap, proof, usage


def offline(event, args):
    # No online reader or remote MIB source is configured. This extra Python
    # audit guard rejects Python networking paths (not an OS-wide native sandbox).
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        raise RuntimeError("network lookup not allowed in starter compile")
    if event in ("socket.connect", "socket.sendto") and len(args) > 1 and isinstance(args[1], tuple):
        raise RuntimeError("network connection not allowed in starter compile")


def output_names(paths):
    return sorted(Path(p).name for p in paths if p is not None)


def work(arm, cpu, out):
    init = {"guard": proof(cpu), "negative_cap": negative_cap(), "usage": usage()}
    sys.addaudithook(offline)
    out.mkdir()
    t = clock()
    module = importlib.import_module("trishul_smi" if arm == "python" else "trishul_smi_rust")
    root_import = elapsed(t)
    t = clock()
    if arm == "python":
        compiler_cls, config_cls, reader_cls = module.MibCompiler, module.CompilerConfig, module.FileReader
        public = module.__version__
    else:
        compile_modules = module.compile_modules
        public = module.version()
    public_import = elapsed(t)
    cfg = {"output_dir": out, "no_texts": False, "reproducible": True,
           "permissive": False, "emit_manifest": True, "emit_oid_index": True, "cache_dir": None}
    t = clock()
    if arm == "python":
        compiler = compiler_cls(config_cls(sources=["https://benchmark.invalid/@mib@"], formats=["json"], **cfg)).add_reader(reader_cls(HERE / "fixtures"))
    else:
        # Native binding constructs its own compiler inside compile_modules().
        native_args = dict(cfg, mib_names=[TARGET], mib_dirs=[str(HERE / "fixtures")], jobs=1)
        native_args["output_dir"] = str(out)
    setup = elapsed(t)
    t = clock()
    if arm == "python":
        res = asyncio.run(compiler.compile(TARGET))
    else:
        res = compile_modules(**native_args)
    compile_api = elapsed(t)
    meas = usage()
    rows = []
    for r in res:
        if arm == "python":
            rows.append({"name": r.name, "status": r.status, "outputs": output_names(r.output_paths),
                         "warnings_count": len(r.warnings), "missing_dependencies": sorted(r.missing_dependencies),
                         "is_dependency": r.is_dependency, "error": r.error is not None})
        else:
            rows.append({"name": r["name"], "status": r["status"], "outputs": output_names([r.get("output_path")]),
                         "warnings_count": len(r.get("warnings") or []),
                         "missing_dependencies": sorted(r.get("missing_dependencies") or []),
                         "is_dependency": r.get("is_dependency"), "error": bool(r.get("error"))})
    # Preserve even non-successful compiler outcomes; runner reports rather than
    # manufacturing missing output. All artifacts remain in the private run dir.
    outdoc = {"arm": arm, "public_version": public, "initial": init,
              "stages": {"root_import": root_import, "public_api_import": public_import,
                         "setup": setup, "compile_api": compile_api},
              "active_usage": meas, "end_guard": proof(cpu), "packages": installed(arm),
              "python": list(sys.version_info[:3]), "compiler_results": sorted(rows, key=lambda r:r["name"]),
              "output_files": sorted(p.name for p in out.iterdir())}
    print(json.dumps(outdoc, sort_keys=True), flush=True)


if __name__ == "__main__":
    work(sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]))


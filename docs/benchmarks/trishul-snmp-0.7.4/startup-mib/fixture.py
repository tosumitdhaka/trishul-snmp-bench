"""Generate logically identical synthetic scalar symbols in each supported artifact format."""

import hashlib
from pathlib import Path

from spec import MODULES, PREFIX, SYMBOLS, base, module, oid, symbol


def generate(root):
    root = Path(root)
    root.mkdir()
    t = root / "json"
    p = root / "compiled"
    t.mkdir()
    p.mkdir()
    manifests = []
    index = {}
    for m in range(MODULES):
        name = module(m)
        fname = f"{name}.json"
        manifests.append({"module": name, "file": fname})
        objects = {}
        for s in range(SYMBOLS):
            o = oid(m, s)[:-1]
            text = ".".join(map(str, o))
            sym = symbol(s)
            objects[sym] = {
                "oid": text,
                "oid_path": list(o),
                "object_type": "OBJECT-TYPE",
                "class": "objecttype",
                "nodetype": "scalar",
                "syntax": "Integer32",
                "max_access": "read-only",
                "status": "current",
                "description": "Synthetic benchmark scalar.",
            }
            index[text] = {"module": name, "object": sym}
        obj = {
            "module": name,
            "language": "SMIv2",
            "schema_version": "1.1",
            "producer_version": "0.7.4",
            "generated_by": "trishul-smi",
            "imports": {},
            "objects": objects,
            "types": {},
            "notifications": {},
        }
        (t / fname).write_text(base.pack(obj) + "\n")
        # Ordinary generated PySNMP MIB module, no external compiler or MIB downloads.
        text = (
            '(MibScalar, Integer32) = mibBuilder.import_symbols("SNMPv2-SMI", "MibScalar", "Integer32")\n'
            f"prefix = {PREFIX + (m + 1,)!r}\n"
            f'symbols = {{f"item{{i:03d}}": MibScalar(prefix+(i+1,), Integer32()).setMaxAccess("read-only") for i in range({SYMBOLS})}}\n'
            f'mibBuilder.export_symbols("{name}", **symbols)\n'
        )
        (p / f"{name}.py").write_text(text)
    (t / "manifest.json").write_text(
        base.pack({"schema_version": "1.1", "producer_version": "0.7.4", "modules": manifests})
        + "\n"
    )
    (t / "oid_index.json").write_text(base.pack({"schema_version": "1.1", "oids": index}) + "\n")
    info = {}
    for directory in (t, p):
        items = {
            f.name: {
                "sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
                "bytes": f.stat().st_size,
            }
            for f in sorted(directory.iterdir())
        }
        info[directory.name] = {
            "files": items,
            "total_bytes": sum(x["bytes"] for x in items.values()),
        }
    return info

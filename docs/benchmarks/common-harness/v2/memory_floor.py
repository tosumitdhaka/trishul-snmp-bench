"""No-network same-executable control: inherited ru_maxrss vs post-exec process VmHWM."""

import argparse
import json
import os
import resource
import statistics
import sys
from pathlib import Path

from bridge import limit, need, resources, sha
from process import capture, memory


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["run", "parent", "noop"])
    p.add_argument("--cpu", type=int)
    p.add_argument("--padding", type=int, choices=[0, 32], default=0)
    a = p.parse_args()
    cpu = a.cpu if a.cpu is not None else min(os.sched_getaffinity(0))
    limit(cpu)
    if a.mode == "noop":
        print(
            json.dumps(
                {
                    "post_exec": memory(),
                    "ru_maxrss": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "guard": resources(cpu),
                }
            )
        )
    elif a.mode == "parent":
        pad = bytearray(a.padding << 20)
        for i in range(0, len(pad), 4096):
            pad[i] = 1
        parent = memory()
        info, raw = capture(
            [sys.executable, "-B", str(Path(__file__).resolve()), "noop", "--cpu", str(cpu)], cpu, 8
        )
        need(info["status"] == "ok", "noop child")
        print(json.dumps({"padding_mib": a.padding, "parent": parent, "child": json.loads(raw)}))
    else:
        rows = []
        for amt in (0, 32, 32, 0):
            info, raw = capture(
                [
                    sys.executable,
                    "-B",
                    str(Path(__file__).resolve()),
                    "parent",
                    "--cpu",
                    str(cpu),
                    "--padding",
                    str(amt),
                ],
                cpu,
                12,
            )
            need(info["status"] == "ok", "control parent")
            rows.append(json.loads(raw))

        def change(get):
            return statistics.mean(
                get(r) for r in rows if r["padding_mib"] == 32
            ) - statistics.mean(get(r) for r in rows if not r["padding_mib"])

        ru = change(lambda r: r["child"]["ru_maxrss"])
        hwm = change(lambda r: r["child"]["post_exec"]["VmHWM"])
        need(
            ru >= 16 * 1024 and abs(hwm) < 8192, "new control did not discriminate inherited floor"
        )
        print(
            json.dumps(
                {
                    "rows": rows,
                    "interpreter_sha256": sha(Path(sys.executable).read_bytes()),
                    "ru_maxrss_change_kib": ru,
                    "VmHWM_change_kib": hwm,
                },
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()

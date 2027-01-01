"""One clean installed participant; send stop marker BEFORE post-window validation."""

import asyncio
import json
import platform
import sys
from pathlib import Path

from bridge import digest, emit, installed, need, resources, sha, ticks
from owned import clocks, timed
from process import memory
from profiles import design, jsonrow


def read():
    return json.loads(sys.stdin.readline())


async def main():  # noqa: C901 - explicit measurement and validation phase barriers
    cfg = read()
    cpu = cfg["cpu"]
    case = cfg["case"]
    mode = cfg["topology"]
    backend = cfg["backend"]
    entry = memory()
    guard = resources(cpu)
    identity = installed(cfg["arm"], cfg["payload"])
    tasks = design(case)
    width = len(tasks)
    emit(
        {
            "guard": guard,
            "entry_kib": entry,
            "installed": identity,
            "python": platform.python_version(),
            "interpreter_sha256": sha(Path(sys.executable).read_bytes()),  # noqa: ASYNC240
        }
    )
    need(read() == "setup", "setup barrier")
    # Prepare manager(s). Cold measurements report true contiguous setup+first owned output.
    sessions = []
    calls = []
    creates = 0
    loop = asyncio.get_running_loop()
    if backend == "pure":
        real_endpoint = loop.create_datagram_endpoint

        async def count_endpoint(*args, **kwargs):
            nonlocal creates
            creates += 1
            return await real_endpoint(*args, **kwargs)

        loop.create_datagram_endpoint = (
            count_endpoint  # transparent functional witness, no custom sender
        )

    async def setup():
        from clients import Public

        for _ in range(width if mode == "per-task" else 1):
            obj = Public(backend)
            await obj.open(cfg["port"])
            sessions.append(obj)
        for k, chain in enumerate(tasks):
            obj = sessions[k if mode == "per-task" else 0]
            calls.append(
                [
                    (obj.operation(s), lambda raw, s=s, obj=obj: obj.rows(s, raw, case))
                    for s, _ in chain
                ]
            )

    cold = case == "first-get1"
    if not cold:
        await setup()
    emit({"ready_kib": memory(), "guard": resources(cpu), "sessions": len(sessions)})
    for repeats in cfg["phases"]:
        need(read() == "go", "phase barrier")
        done = []
        tick0 = ticks(cpu)
        before = memory()
        endpoints0 = creates
        group_start = clocks()
        if cold:
            await setup()
        setup_end = clocks()
        for _ in range(repeats):
            # Collect raw values and timestamps. No typed digest or oracle comparisons here.
            obs = [[] for chain in tasks]

            async def chain(k, obs=obs):
                for call, own in calls[k]:
                    obs[k].append(await timed(call, own))

            b0 = clocks()
            if width == 1:
                await chain(0)
            else:
                await asyncio.gather(*(chain(k) for k in range(width)))
            b1 = clocks()
            done.append((b0, b1, obs))
        group_end = clocks()
        emit(
            {
                "stopped": True,
                "start": group_start,
                "end": group_end,
                "setup_end": setup_end,
                "before_kib": before,
                "after_kib": memory(),
                "ticks": [tick0, ticks(cpu)],
            }
        )
        need(read() == "validate", "post-window validation barrier")
        batch = []
        for b0, b1, obs in done:
            # Rows include the last lazy value, observed before its own stop clock.
            got = []
            first = []
            costs = []
            max_call = 0
            for k, chain in enumerate(obs):
                chain_cpu = 0
                prev = (b0[0], b0[1])
                for j, (actual, lo, hi) in enumerate(chain):
                    want = tuple(tasks[k][j][1])
                    need(actual == want, "owned typed output value/order/OID")
                    need(
                        all(prev[x] <= lo[x] <= hi[x] <= b1[x] for x in (0, 1)), "nonmonotone call"
                    )
                    prev = hi
                    cost = hi[1] - lo[1]
                    chain_cpu += cost
                    max_call = max(max_call, cost)
                    if j == 0:
                        first.append([lo[0] - b0[0], hi[0] - b0[0]])
                    got.extend(jsonrow(x) for x in actual)
                costs.append(chain_cpu)
            batch.append(
                {
                    "window": [b0, b1],
                    "output_sha256": digest(got),
                    "rows": len(got),
                    "chain_cpu_ns": costs,
                    "max_call_cpu_ns": max_call,
                    "first_wave_ns": first,
                }
            )
        emit(
            {
                "batches": batch,
                "sessions": len(sessions),
                "endpoint_creations": creates - endpoints0 if backend == "pure" else None,
                "after_validation_kib": memory(),
                "guard": resources(cpu),
            }
        )
    need(read() == "stop", "close barrier")
    for s in sessions:
        await s.close()
    emit({"done": True, "guard": resources(cpu), "end_kib": memory()})


if __name__ == "__main__":
    asyncio.run(main())

"""Native encode/decode batch clock windows; all semantic checks outside windows."""

import sys

from native import PySNMP, Trishul
from spec import CASES, amount, base, clock, elapsed, expected, loaded_vectors


def main(arm, cpu, smoke, k):
    start = base.usage()
    guard = base.proof(cpu)
    neg = base.negative_cap()
    base.emit({"ready": True, "guard": guard, "negative_cap": neg, "usage": start})
    base.need(base.line(sys.stdin) == "go", "controller")
    api = Trishul() if arm == "T" else PySNMP()
    initial = base.usage()
    vectors = loaded_vectors()
    base.need(smoke or vectors is not None, "preflight vectors required")
    generated = {}
    by = []
    order = CASES[k % len(CASES) :] + CASES[: k % len(CASES)]
    for case in order:
        model = api.model(case)
        wire = api.encode(model)
        decode = api.decoder(case)
        want = expected(case)
        base.need(api.normalize(decode(wire), case) == want, "native own-vector semantic proof")
        fixed = wire if vectors is None else bytes.fromhex(vectors[case])
        base.need(api.normalize(decode(fixed), case) == want, "fixed input semantic proof")
        base.need(wire == fixed, "native BER byte mismatch")
        generated[case] = wire.hex()
        warm, n, count = amount(case, smoke)
        # Timed native codec calls return native outputs. Byte comparison and
        # consumption/normalization happen outside the timer, for every output.
        for op in ("encode", "decode"):
            samples = []
            begin = base.usage()
            for j in range(warm + n):
                t = clock()
                if op == "encode":
                    ans = [api.encode(model) for _ in range(count)]
                else:
                    ans = [decode(fixed) for _ in range(count)]
                dt = elapsed(t)
                if op == "encode":
                    base.need(all(x == fixed for x in ans), "encoded bytes drift")
                else:
                    base.need(
                        all(api.normalize(x, case) == want for x in ans),
                        "decoded native message drift",
                    )
                if j >= warm:
                    samples.append(dt)
                del ans
            by.append(
                {
                    "case": case,
                    "op": op,
                    "count": count,
                    "warm": warm,
                    "samples": samples,
                    "wire_bytes": len(fixed),
                    "sha256": base.digest(fixed.hex()),
                    "semantic_sha256": base.digest(want),
                    "verified_messages": (warm + n) * count,
                    "before": begin,
                    "after": base.usage(),
                }
            )
    measured = base.usage()
    base.emit(
        {
            "done": True,
            "vectors": generated,
            "rows": by,
            "setup_usage": initial,
            "usage": measured,
            "end_guard": base.proof(cpu),
            "packages": base.installed("T" if arm == "T" else "D"),
            "python": list(sys.version_info[:3]),
        }
    )


if __name__ == "__main__":
    main(sys.argv[2], int(sys.argv[3]), bool(int(sys.argv[4])), int(sys.argv[5]))

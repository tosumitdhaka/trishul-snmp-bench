# Loopback SNMP profiles (`v0.2.0`)

These synthetic profiles run isolated clients against an independent pure-stdlib loopback fixture (`suites/snmp/suite.py`, backed by `suites/snmp/ber.py`, `suites/snmp/workloads.py`, and golden vectors in `suites/snmp/wire_vectors.py`). No devices, MIB lookup, credentials, or external endpoints are involved.

## Canonical adapters and cohorts

| Descriptor | Cohort | `value_contract` | Interface |
| --- | --- | --- | --- |
| `adapters/snmp/trishul_snmp.json` | `snmp-python-native` | `typed` | `python-api` |
| `adapters/snmp/pysnmp_v1arch.json` | `snmp-python-native` | `typed` | `python-api` |
| `adapters/snmp/pysnmp_v3arch.json` | `snmp-python-native` | `typed` | `python-api` |
| `adapters/snmp/puresnmp.json` | `snmp-python-native` | `values` | `python-api` |
| `adapters/snmp/trishul_snmp_rust_py.json` | `snmp-python-pyo3` | `values` | `python-native-binding` |
| `adapters/snmp/rust_native.json` | `snmp-rust-native` | — | `native-executable` *(feature-gated via `runners/snmp-native`)* |
| `adapters/snmp/tsnmp_py_cli.json` | `snmp-cli` | — | `native-executable` |
| `adapters/snmp/tsnmp_rust_cli.json` | `snmp-cli` | — | `native-executable` |
| `adapters/snmp/netsnmp_cli.json` | `snmp-cli` | — | `native-executable` |

Legacy `v0.1` descriptors (`manager.json`, `dispatcher.json`, `binding.json`, and `client.py`) have been retired.

## Profile catalog (18 capabilities)

- `snmp.v1.get.integer`, `snmp.v2c.get.integer`
- `snmp.v2c.get.mixed` (retained legacy alias) / `snmp.v2c.get.mixed-typed` (strict API-tagged ASN.1 types)
- `snmp.v2c.get.mixed-values` (ordered values + independently verified wire tags)
- `snmp.v2c.get.batch20` (long-form BER), `snmp.v2c.get.concurrent32`, `snmp.v2c.get.toobig`
- `snmp.v2c.walk.getnext`, `snmp.v2c.walk.bulk200` (RFC 3416 §4.2.3 row-major)
- `snmp.v2c.set.readback`
- `snmp.v1.trap.send`, `snmp.v2c.trap.send`, `snmp.v2c.trap.receive`
- `snmp.v2c.inform.send`, `snmp.v2c.inform.receive`
- `snmp.v2c.agent.capacity`, `snmp.v3.usm.get`

Optional profile `params` & controls:
- `transport`: `"udp"` (default), `"udp6"`, or `"tcp"`.
- `allow_ephemeral_ports`: `false` (default) or `true` (for stateless CLI adapters like `netsnmp-cli`/`tsnmp-py-cli` or clients like `puresnmp` that open a new socket per call).
- `controls.timing_scope`: `"startup-inclusive"` (default) or `"steady-state"` with `warmup_ops` and `measure_ops` (requires `controls.mode: "controlled"` and a nonnegative `cpu`).

## Use an existing local installation

From the repository root, using a private existing `$RUN` directory:

```sh
python3 -B profiles/snmp/make_manifest.py integer \
  --wheelhouse "$WHEELS" --venvs "$VENVS" --out "$RUN/snmp-integer.json"
python3 -B bench.py plan "$RUN/snmp-integer.json"
python3 -B bench.py run "$RUN/snmp-integer.json" --out "$RUN/snmp-receipt.json" \
  --warmup 1 --repeats 5 --order balanced-serial
python3 -B bench.py replay "$RUN/snmp-integer.json" "$RUN/snmp-receipt.json"
python3 -B bench.py compare "$RUN/snmp-integer.json" "$RUN/snmp-receipt.json" > "$RUN/compare.json"
python3 -B tools/render_summary.py "$RUN/compare.json"
```

Use `mixed-typed`, `mixed-values`, `batch20`, or full `snmp.*` IDs with fresh output filenames. Keep generated machine-specific manifests and receipts outside the repository.

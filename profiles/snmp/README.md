# Loopback SNMP profiles (v0.2.0)

These synthetic profiles run isolated clients against an independent pure-stdlib loopback fixture (`suites/snmp/suite.py`, backed by `suites/snmp/ber.py`, `suites/snmp/workloads.py`, and golden vectors in `suites/snmp/wire_vectors.py`). No devices, MIB lookup, credentials, or external endpoints are involved.

## Canonical adapters and cohorts

| Descriptor | Cohort | Interface |
|---|---|---|
| `adapters/snmp/trishul_snmp.json` | `snmp-python-typed` | `python-api` |
| `adapters/snmp/trishul_snmp_rust_py.json` | `snmp-python-pyo3` | `python-native-binding` |
| `adapters/snmp/puresnmp.json` | `snmp-python-values` | `python-api` |
| `adapters/snmp/pysnmp_v1arch.json` | `snmp-python-v1arch` | `python-api` |
| `adapters/snmp/pysnmp_v3arch.json` | `snmp-python-v3arch` | `python-api` |
| `adapters/snmp/netsnmp_cli.json` | `snmp-cli` | `native-executable` |

Legacy v0.1 descriptors (`manager.json`, `dispatcher.json`, `binding.json`, and `client.py`) have been retired.

## Profile catalog

- `snmp.v1.get.integer`, `snmp.v2c.get.integer`
- `snmp.v2c.get.mixed` (legacy alias) / `snmp.v2c.get.mixed-typed` (strict API-tagged ASN.1 types)
- `snmp.v2c.get.mixed-values` (ordered values + independently verified wire tags)
- `snmp.v2c.get.batch20` (long-form BER), `snmp.v2c.get.concurrent32`, `snmp.v2c.get.toobig`
- `snmp.v2c.walk.getnext`, `snmp.v2c.walk.bulk200` (RFC 3416 §4.2.3 row-major)
- `snmp.v2c.set.readback`
- `snmp.v1.trap.send`, `snmp.v2c.trap.send`, `snmp.v2c.trap.receive`
- `snmp.v2c.inform.send`, `snmp.v2c.inform.receive`
- `snmp.v2c.agent.capacity`, `snmp.v3.usm.get`

Optional profile `params`:
- `transport`: `"udp"` (default), `"udp6"`, or `"tcp"`.
- `allow_ephemeral_ports`: `false` (default) or `true` (for clients like `puresnmp` that open a new socket per call).
- `timing_scope`: `"startup-inclusive"` (default) or `"steady-state"` with `warmup_ops` and `measure_ops`.

## Use an existing local installation

From the repository root:

```sh
python profiles/snmp/make_manifest.py integer --wheelhouse /path/to/wheels --venvs /path/to/venvs --out /tmp/snmp-integer.json
python bench.py plan /tmp/snmp-integer.json
python bench.py run /tmp/snmp-integer.json --out /tmp/snmp-receipt.json
python bench.py replay /tmp/snmp-integer.json /tmp/snmp-receipt.json
```

Use `mixed-typed`, `mixed-values`, `batch20`, or full `snmp.*` IDs with fresh output filenames. Keep generated machine-specific manifests and receipts outside the repository.

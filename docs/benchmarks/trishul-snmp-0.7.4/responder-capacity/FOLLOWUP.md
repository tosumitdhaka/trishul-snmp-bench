# Separate follow-up: preloaded 65,536-leaf responders

Strict replay passed for this follow-up only: 12 cells, 181,573 validated requests out of 181,573 admitted. Zero timeouts, SNMP errors, other call failures or mistyped replies. The [original full schedule](RESULTS.md) still failed its resource proof; none of its cells is replaced by these results.

Four freshly launched responder/poller pairs on the original swapped placement only (poller guest CPU 1, responder 0). Fixed T poller. The first pair of arm passes ran P then T at ascending concurrency, the second T then P at descending concurrency. Each cell has a new 5 s admission window plus complete drain. Both repeats are printed rather than masking drift in a pooled median.

| Block | In flight | T valid req/s | P valid req/s | T p95 ms | P p95 ms |
|---|---:|---:|---:|---:|---:|
| 1 | 1 | 2,105.4 | 766.9 | 1.090 | 2.389 |
| 1 | 8 | 6,449.2 | 861.7 | 1.455 | 15.055 |
| 1 | 32 | 7,295.6 | 404.1 | 5.021 | 134.411 |
| 2 | 32 | 5,538.3 | 854.9 | 6.680 | 62.193 |
| 2 | 8 | 7,561.7 | 650.5 | 1.194 | 23.660 |
| 2 | 1 | 3,252.6 | 550.0 | 0.391 | 4.492 |

Same-host guest CPU steal ranged 1.2–49.9% across these cells. Only this table size, mode, guest placement and local poller are represented. Two blocks do not establish general throughput, a maximum-capacity knee or a tail distribution across environments.

[Follow-up manifest](followup-manifest.json) · [Raw aggregate](followup.json) · [Per-cell CSV](followup.csv).

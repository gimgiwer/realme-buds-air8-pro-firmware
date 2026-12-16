# Eight modules in one ANC-assist registration pass

English | [Русский](assist-registration.ru.md) · [Stored pairs](init-audio-peripheral-state.md) · [Frame dispatch](xip-assist-rate-dispatch.md)

In stock firmware **1.1.0.90**, eight modules register in one local sequence. Seven return a processing rate of 16,000 and only `fir_lms` returns 32,000. The setup mask alone cannot identify the module: wind detection and custom leakage return the same mask but write opposite values to two configuration fields.

See also: [Shared ANC setup fields and derived gates](xip-anc-assist-config-prefix.md).

## How the two tables stay paired

Two call sites at `0x0c0fd78e` and `0x0c0fd95a` reach `0x0c0f7d38`. The eight calls starting at `0x0c0f7d3a` run in the order below. KWS takes a short detour via `0x0c0f6daa`. The first registrar at `0x0c0f621c` reads the current index from `0x200e7200`, saves the name and context at `0x200e7204 + 8×index`, and puts the first table in `0x200e7178 + 4×index`. It increments the count and returns the **old** index. Each initializer stores that index in its own handle word. The second registrar at `0x0c0f61f4` indexes `0x200e70f4` through that saved word, not through another name lookup.

Positions below are relative to the starting index of one ordinary pass, not guaranteed absolute runtime IDs. Pair and table columns use **unpacked file offsets**, not code addresses. The first table's +0 callback supplies the mask. The second table supplies the rate at +`0x10` and the frame callback at +`0x1c`. The [dispatcher](xip-assist-rate-dispatch.md) checks selection, non-null slots and exact rate separately. A registered callback need not run.

| Position | Module | Pair | First table | Second table | Setup mask | Rate (Hz) |
| ---: | --- | --- | --- | --- | --- | ---: |
| 0 | [`anc`](xip-anc-assist-core.md) | `0x240818` | `0x20589c` | `0x20587c` | `0x00007` | 16,000 |
| 1 | [`kws`](xip-wd-kws-local-callbacks.md) | `0x242244` | `0x205978` | `0x205958` | `0x00004` | 16,000 |
| 2 | [`custom_leak_detect`](xip-pnc-custom-leak-assist.md) | `0x24225c` | `0x2059d0` | `0x2059b0` | `0x80002` | 16,000 |
| 3 | [`fir_anc_open_leak`](xip-fir-anc-leak-assist.md) | `0x241c40` | `0x2058f4` | `0x2058d4` | `0x00001` | 16,000 |
| 4 | [`fir_lms`](xip-fir-assist-front-end.md) | `0x241c38` | `0x2058c8` | `0x2058a8` | `0xc0007` | 32,000 |
| 5 | [`noise_adapt_anc`](xip-noise-assist-setup.md) | `0x241c48` | `0x205920` | `0x205900` | `0x00001` | 16,000 |
| 6 | [`pnc_adapt_anc`](xip-pnc-custom-leak-assist.md) | `0x24224c` | `0x2059a4` | `0x205984` | `0x80007` | 16,000 |
| 7 | [`wd`](xip-wd-kws-local-callbacks.md) | `0x24223c` | `0x20592c` | `0x205938` | `0x80002` | 16,000 |

## A mask hides which module wrote the state

The selector at `0x0c0f55c4` scans 32 positions in ascending order, ORs each selected non-null callback's return and keeps the low 20 bits. Enumerating all **256 synthetic subsets** of just these eight rows produces **10 distinct masks**. For example, 128 subsets produce `0xc0007` and 97 produce `0x80007`. The counts measure ambiguity, not frequency of use. No evidence here says all subsets occur or that these eight modules are the only possible users of the array.

The setup stores are not OR operations. Both `custom_leak_detect` and `wd` return `0x80002`, set +`0x2c` to 1 and clear +`0x260` in the shared configuration at `0x200cbccc`. Custom leakage writes `(+0x2bc, +0x2f8) = (0, 1)`. Wind writes `(1, 0)`. If both run in the order above on that same configuration, wind is the later writer. Selecting either alone or both together therefore produces the same returned mask, not necessarily the same state.

## Registration literals

The index adds **97 bytes**. Ranges are half-open. The selection vector, second-table vector, first registrar's three pointers and shared configuration return occupy `[0x0dd5f8,0x0dd5fc)`, `[0x0de204,0x0de208)`, `[0x0de240,0x0de24c)` and `[0x0df104,0x0df108)`. The pair, name and handle operands for KWS, PNC and custom leakage occupy `[0x0dfd2c,0x0dfd38)`, `[0x0dfda8,0x0dfdb4)` and `[0x0dff5c,0x0dff68)`. The names of the noise, wind, KWS and PNC modules occupy `[0x1a86e8,0x1a86f8)`, `[0x1a86f8,0x1a86fb)`, `[0x1a86fc,0x1a8700)` and `[0x1a8700,0x1a870e)`. This excludes alignment gaps.

The [checker](../analysis/verify_assist_registration.py) verifies the image digest, both registrations, 24 method pointers, the shared writes and the synthetic mask counts. It also checks the FIR setup call at `0x0c0f7866` and nine direct calls to the [known terminal path](ram2-rate-expansion.md) at `0x0c1b60c0`. Stopping those specific fallthroughs prevents the Thumb walk from treating adjacent data as code. The resulting instruction marks are candidates, not a count of understood functions.

```sh
python3 analysis/verify_assist_registration.py unpacked.bin --matrix
```

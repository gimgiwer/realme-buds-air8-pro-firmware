# Upper-RAM dynamic-EQ band analyzer

[Русская версия](upper-ram-deq-band-analysis.ru.md)

Stock 1.1.0.90 dynamic EQ can filter each input channel into separate analysis bands before [computing gain](xip-dynamic-eq-gain-update.md). The analyzer uses a 32-byte section record and computes a mean magnitude for each band. This is not the [20-byte output biquad](upper-ram-deq-output-biquad.md), and the static call path does not show that the feature is active on hardware.

See also: [Dynamic EQ initial gains and envelope coefficients](xip-deq-setup-envelope-coefficients.md).

## Per-band PCM, distinct from the output cascade

For each selected band, the 24-bit path rereads signed words from the original channel and converts them to binary32 before multiplying by `2^-23` (`0x0c0de894..0x0c0de8b2`). The 16-bit path uses signed halfword loads and multiplies by `2^-15` instead (`0x0c0debe2..0x0c0dec00`). These are representation scales before filtering, not physical gains. Both paths use the configured sample count at `C+8`, the channel stride at `C+0x10`, and the same binary32 scratch array `*(C+0x24c)`. They repeat the input copy for every band rather than analyzing the preceding band's filtered output.

The calls at `0x0c0de8c6` and `0x0c0dec14` pass the current row in the array starting at `C+0x144`, count **1** for the section argument and the float scratch array as data. Veneer `0x0c1b5e70` loads `0x0035ed85` for the routine at `0x0035ed84`. Each processed sample replaces its scratch input with its filtered result; sample feedback is local to the row.

Both width paths restart the section pointer at `C+0x144` for the next lane without clearing the rows. Consecutive lanes therefore [share each band’s history](xip-deq-analysis-band-constructor.md), although their mean slots are 24 bytes apart.

## Recurrence state and the mean

The analyzer reads coefficients `[a1,a2,b0,b1,b2]` at row offsets `+0,+4,+8,+0xc,+0x10`. It reads and updates `D2` and `D1` at `+0x14` and `+0x18`, in that order. The last output is written to `+0x1c` but not read in this routine (`0x0035ed9c..0x0035edf0`). In particular, the D2 feedback product rounds separately, while both D1 updates use fused operations. The two feedback words here are the original `a1,a2` signs; the separate output biquad instead reads already negated feedback coefficients.

For a positive sample count `N`, both XIP callers form `r = RN32(1/N)` once and start `M` at positive zero. Each `abs(y)*r` is folded into `M` with one fused rounding (`0x0c0de8dc..0x0c0de902`, `0x0c0dec28..0x0c0dec50`). The result slot advances by four bytes, and the band row by `0x20` bytes. This is neither RMS nor a final division of a previously rounded sum of magnitudes.

```text
FMA(a,b,c) = one binary32 rounding of a*b+c
for each local sample x already scaled to binary32:
    y  = FMA(b0, x, D1)
    t  = FMA(b1, x, D2)
    D1 = FMA(-a1, y, t)
    D2 = FMA(b2, x, -RN32(a2*y))
    last = y
    write y back to its scratch word

M = +0; r = RN32(1/N)
for each filtered sample y:
    M = FMA(abs(y), r, M)
```

## Synthetic check

Take the host fixture `PCM16 = [1036,−8134,15433,−22041,1776]`, with coefficients `[-0.25,0.125,0.5,0.25,-0.125]` in the order above and `D2=-0.25`, `D1=0.125`. Feeding each integer multiplied by 256 through the 24-bit path gives the same normalized samples. Both produce the words below even if the previous `last` word differs. The change in the final column is solely the choice of mean-accumulation order.

| Host result | Binary32 words |
| --- | --- |
| Five filtered scratch words | `0x3e103000 0xbea97a00 0x3d8d9200 0xbe03fb40 0xbe7692f0` |
| Saved `[D2,D1,last]` | `0x3cbf12f0 0x3d5b4eb0 0xbe7692f0` |
| Actual mean, per-sample fused accumulation | `0x3e3a7f09` |
| Negative control, round the sum then divide | `0x3e3a7f0a` |

## Checked file spans

Two new spans total eight data bytes; the 24-bit scale and positive-zero mean seed were already typed. The upper-RAM analyzer was already a code candidate. No firmware or root changes.

| Unpacked bytes | Witness |
| --- | --- |
| `0x0c6b78..0x0c6b7c` | Binary32 `0x38000000` active in the signed 16-bit analyzer input loop |
| `0x19de7c..0x19de80` | Thumb target `0x0035ed85` for the analysis veneer |

```sh
python3 analysis/verify_upper_ram_deq_band_analysis.py /path/to/unpacked.bin
```

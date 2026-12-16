# Main XIP: limits on the local ear-scan EQ rows

English | [Русский](xip-ear-scan-local-eq-row-limits.ru.md) · [Earlier smoothing and sign gate](xip-ear-scan-spectrum-smoothing.md) · [Ear-scan overview](hearing-and-ear-scan.md)

The local ear-scan output in stock **1.1.0.90** has three six-word columns. It separately limits a gain-like value, converts a selected signed bin to frequency, and limits or clears a Q-like value. A frequency that is rejected here does **not** make the gain word zero. This starts with already selected local rows, not their ranking, later packing, registration or any physical or clinical interpretation.

See also: [Ear scan: sorting and tied rows](xip-ear-scan-local-row-ordering.md).

## Selected fields and independent gain limit

At `0x0c09456c..0x0c09459e` the worker reads a signed selected-row index to fetch the two numerical words from separate source arrays. It also reads a separate signed bin halfword from its own cursor. Both source-word reads use the same selected-row index; the signed bin is the value converted, not that scratch index. The routine writes the three columns to distinct local destinations.

The frequency conversion at `0x0c09457a..0x0c094590` takes the signed bin to binary32, multiplies by the literal 32,000 and then by the literal 1/256, with a binary32 rounding after each multiplication. For the ordinary small bins below this is exactly **125 × bin**. This conversion constant is not a measurement of a device sample rate.

The limit loop at `0x0c0945a4..0x0c094646` processes six local slots. It handles gain first, clamping values strictly above +2 to +2 and values strictly below −2 to −2 (`0x0c094610..0x0c094628`, `0x0c0945c6`). This does not depend on the result of either subsequent frequency comparison, and the frequency reset branch never writes the gain column.

## Edge behavior of frequency and Q-like value

For finite values, the loop uses two different frequency intervals. The frequency is preserved on the **closed** interval [500,12000]. If it is outside, the loop writes positive zero to both frequency and Q-like value at `0x0c09463a..0x0c09463e`. Q is considered for clamping only in the **open** interval (500,12000): inside, it is limited to [2,6] (`0x0c0945f6..0x0c094606`, `0x0c0947b4..0x0c0947c2`); equality with either frequency boundary preserves frequency while clearing Q only. Every finite gain has already been limited independently. The final normal return loads binary32 +0 at `0x0c094646`.

```text
# RN is binary32 rounding; k is the supplied signed bin halfword.
f = RN(RN(RN(k) * 32000) * (1/256))
g = min(2, max(-2, supplied_gain))
if f < 500 or f > 12000:
    f, q = +0.0, +0.0
else if f == 500 or f == 12000:
    q = +0.0
else:
    q = min(6, max(2, supplied_q))
return column_values(f, g, q)
```

This scope does not use a fixed number of surviving candidates to infer the number of filters installed. The [earlier search](xip-ear-scan-spectrum-smoothing.md) initializes its requested interval to bins 7–84. **If a supplied bin is inside that interval**, its calculated frequency is 875–10,500 and therefore in the interior Q branch. The compiled limit loop also supports the other finite bins illustrated here; the examples do not assert that the stock candidate stage produces those bins.

## Six synthetic local slots

| Supplied bin | Supplied gain | Supplied Q-like value | Stored frequency / gain / Q-like value |
| ---: | ---: | ---: | --- |
| 3 | 3.25 | 4 | 0 / 2 / 0 |
| 4 | −3.5 | 4 | 500 / −2 / 0 |
| 5 | 2 | 1.25 | 625 / 2 / 2 |
| 84 | −2 | 7 | 10500 / −2 / 6 |
| 96 | 1.5 | 4 | 12000 / 1.5 / 0 |
| 97 | −1.75 | 4 | 0 / −1.75 / 0 |

The first and last rows show gain preservation under frequency rejection. The second and fifth rows distinguish the boundary’s **Q-only** clear from that rejection. The checker fingerprints all 18 output words arranged as three columns, not six interleaved records. These are synthetic inputs to the last local conversion stage, not a reconstruction of actual ear-scan data.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x07c664,0x07c668)` | Positive-zero literal returned by the normal output loop. |
| `[0x07c698,0x07c6b0)` | Two selected source array pointers, two frequency scale words and the low/high frequency limits. |

The [checker](../analysis/verify_xip_ear_scan_local_eq_row_limits.py) pins the stock digest, the two distinct input cursors, each limit branch and the six finite controls. This classifies 28 literal bytes, adds no roots and needs no firmware or device execution.

```sh
python3 -B analysis/verify_xip_ear_scan_local_eq_row_limits.py unpacked.bin
```

# Main XIP: ear-scan run admission and local candidate values

English | [Русский](xip-ear-scan-local-run-candidates.ru.md) · [Earlier smoothing and sign gate](xip-ear-scan-spectrum-smoothing.md) · [Later row ranking](xip-ear-scan-local-row-ordering.md) · [Final local row limits](xip-ear-scan-local-eq-row-limits.md)

The local ear-scan arithmetic in stock **1.1.0.90** checks an inclusive range of smoothed bins before writing a candidate. The admission decision uses a rounded **mean** of the range, but the retained gain-like word is the range’s **extreme**, not that mean. This covers the two ordinary finite branches with already supplied, ordered run ranges. It does not interpret how those ranges are formed or assign any physical or clinical significance.

## Exact mean and strict thresholds

The positive-run loop at `0x0c094174..0x0c0941b6` and the negative-run loop at `0x0c09434e..0x0c094390` separately load the signed start and end bin halfwords. In each, the denominator is `n = end−start+1`. The loop obtains a rounded binary32 reciprocal of n, starts at positive zero, and runs an ascending fused multiply-add of each bin with that reciprocal. It does **not** sum the bins first and divide once at the end.

The positive mean must be strictly greater than the stored word `0x3e19999a` (about +0.15). The negative mean must be strictly less than `0xbe19999a` (about −0.15). In either branch equality rejects the range without appending a candidate. This is separate from the earlier condition requiring a spectrum with both signs.

## Retained peak bin, gain and width quantity

For an accepted multi-bin positive range, `0x0c0946b8..0x0c094714` tracks the greatest value; for an accepted multi-bin negative range, `0x0c094742..0x0c09478c` tracks the least. Both initialize with the first bin and replace it only on a strict comparison, so the **earlier bin** of equal extrema survives. The selected bin number and its original smoothed value are what the later candidate arrays receive.

For one bin, the local width-like value is exactly 6. Otherwise both branches divide binary32 `(peak_bin+1)` by the separately rounded product of `end−start` and the stored coefficient `0x3f34fdf4` (about 0.707). This denominator uses **end−start**, not the inclusive count used for admission. The two calculations end at `0x0c094730` and `0x0c0947a8`, before the separate final [Q-like value limits](xip-ear-scan-local-eq-row-limits.md).

```text
# RN is binary32 rounding; D contains finite, already-smoothed words.
w = RN(1 / (end - start + 1))
a = +0.0
for k in start .. end:
    a = FMA(D[k], w, a)
if not (a > positive_threshold if positive_run else a < negative_threshold):
    skip_candidate()
else:
    window = D[start:end+1]
    j = first_index_of_max(window) if positive_run else first_index_of_min(window)
    p = start + j
    q = 6 if start == end else RN(RN(p + 1) / RN(RN(end - start) * coefficient))
    append_candidate(p, D[p], q)
```

The peak-finding expressions use **original buffer indices**, not indices relative to the run. The two operations are pure local candidates; the resulting Q-like value can exceed 6 before the later formatter limits it.

## Finite host controls

| Supplied inclusive range | Smoothed values in order | Retained peak bin / gain / width word |
| --- | --- | --- |
| 7–10, positive | [0.125,0.5,0.5,0.125] | 8 / 0.5 / `0x4087c8f6` |
| 20–23, negative | [−0.125,−0.5,−0.5,−0.125] | 21 / −0.5 / `0x4125f59e` |

Singleton runs exactly at either threshold are rejected. The next binary32 word away from zero is accepted and receives width value 6. The checker also exercises a positive run using words `0x3e199998`, `0x3e19999b`, `0x3e19999b`. The stock arithmetic yields `0x3e19999a` and rejects it; summing first and dividing once would yield `0x3e19999b` and admit it. The negative mirror has the same difference in admission. These are synthetic mathematical controls, not evidence of live scan behavior.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x07c23c,0x07c24c)` | Positive run-table cursor, threshold, width coefficient and zero accumulator. |
| `[0x07c658,0x07c664)` | Negative threshold, repeated width coefficient and run-table cursor. |

The [checker](../analysis/verify_xip_ear_scan_local_run_candidates.py) pins the stock image and witnesses the two mean loops, signed extrema and width calculation. This classifies 28 literal bytes. The reused negative-loop zero literal was already classified by the row-limit pass and is not counted again. No roots, firmware execution or device measurement.

```sh
python3 -B analysis/verify_xip_ear_scan_local_run_candidates.py unpacked.bin
```

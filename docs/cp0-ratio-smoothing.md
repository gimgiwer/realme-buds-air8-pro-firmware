# CP0 four-band RMS and held-ratio smoothing

English | [Русский](cp0-ratio-smoothing.ru.md) · [Other local CP0 ratios](cp0-voice-nominal-math.md)

Stock **1.1.0.90** CP slot 0 computes four local band measurements, conditionally updates four held values and passes on four capped ratios. The update threshold and the final caps serve different purposes. This verifies compiled DSP arithmetic, not physical channel identities, model contents, a selected preset or observed device behavior.

See also: [CP0 gain interpolation across bins](cp0-band-gain-interpolation.md).

See also: [CP0 voice setup: conversion of gain and power factors](cp0-voice-setup-scalar-maps.md).

## The two measurements use the same inclusive bands

For the ordinary nonempty-band path, `0x002069ca..0x00206a32` uses the bin count **M** and rate word to form binary32 bin spacing **rate/(2(M−1))**. It divides three local edge values by that spacing and truncates each to an unsigned bin index. The resulting edges are **[0, b1, b2, b3, M−1]**. Bounds are **inclusive**: the loop uses **upper−lower+1** samples and starts the next band at the previous upper index. For example, with five bins and internal edges 1, 2 and 3, the four ranges are **[0,1]**, **[1,2]**, **[2,3]** and **[3,4]**. An internal boundary is included in both adjacent band measurements.

Call the two existing local vectors **V** and **W**. The first loop sums **V[j]²** with a fused multiply-add per bin, divides once by the count and takes the square root at **`0x00206a66..0x00206a7c`**. The second loop first forms **z=b32(b32(1−W[j])×V[j])** and sums **z²** in the same order, then divides and takes the square root (**`0x00206a92..0x00206ab8`**). The selected square-root helper executes `VSQRT.F32` for these nonnegative means at `0x002081e6`. The two vectors of resulting RMS values, **A** and **B**, are stored through context pointers +`0x30` and +`0x34`, respectively. This is RMS over each band's own samples, not smoothing over bins shared by separate physical microphones.

## The strict gate and the capped ratio are separate

The state pointer at context +`0x38` supplies the old four-word vector **S**. For each k, the code computes **B[k]/(A[k]+eps)** with an addition and division rounded separately to binary32. It updates **S[k]** only when this ratio is **strictly greater** than the stored threshold **0x3f666666** (about 0.9). For finite values that are equal to or below it, the old word is retained. The other coefficients are binary32 **0x3d4ccccd** (about 0.05), **0x3f733333** (about 0.95) and denominator epsilon **0x2edbe6ff** (about 1e−10).

The cap path uses a different numerator and denominator: the direct numerator words at context +`0x54`, +`0x58`, +`0x5c`, +`0x60` are divided by the **latest** corresponding **S[k]+eps**, then limited by the separate words at +`0x44`, +`0x48`, +`0x4c`, +`0x50`. The four results are written to stack offsets +`0x28` through +`0x34` and the stack vector is passed at `0x00206c4c` → `0x002065d8`. For the fourth band the taken update path is out of line, at `0x0020701c..0x00207034`; it reads a duplicate coefficient pair and rejoins before forming the capped ratio.

```text
for k in 0..3:
    gate = b32(B[k] / b32(A[k] + eps))
    if gate > threshold:
        new_term = b32(B[k] * feed)
        S[k] = fma32(S[k], hold, new_term)
    measured = b32(numerator[k] / b32(S[k] + eps))
    result[k] = min(measured, cap[k])
```

Here `b32` rounds to binary32 and `fma32` rounds the combined product and addition once. The B term is rounded **before** the fused operation. The four checked state stores are `0x00206b10`, `0x00206b70`, `0x00206bd0` and `0x00207030`. A held state can still yield a new or capped output when its numerator changes.

For a host example, use **A=[1,1,1,1]**, **B=[0.75, threshold, 1.25, 2]**, and old **S=[0.25,0.5,0.25,1.5]**. The first two lanes do not write state, including equality on the second. With numerators **[0.125,0.25,0.25,1]** and caps **[1,0.375,threshold,0.75]**, the exact binary32 words are:

| Vector | Band 0 | Band 1 | Band 2 | Band 3 |
| --- | --- | --- | --- | --- |
| Latest state S | `0x3e800000` | `0x3f000000` | `0x3e99999a` | `0x3fc33333` |
| Capped result | `0x3f000000` | `0x3ec00000` | `0x3f555555` | `0x3f27de6d` |

For the five-bin example above, a separate synthetic **V=[1,2,3,4,5]**, **W=[0,0.5,0,0.5,0]** gives **A=[sqrt(2.5),sqrt(6.5),sqrt(12.5),sqrt(20.5)]** and **B=[1,sqrt(5),sqrt(6.5),sqrt(14.5)]**, with binary32 rounding. These examples do not assert active stock edge or gain settings.

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x023f04,0x023f14)` | Zero accumulator, strict gate threshold and the first three bands' feed/hold coefficients. |
| `[0x023f24,0x023f28)` | Denominator epsilon shared by the two kinds of ratios. |
| `[0x0241e0,0x0241e8)` | Duplicate feed/hold pair read by the fourth-band update. |

These three spans add **28 typed bytes**. They do not include any adjoining pointers or coefficient payloads from other functions. The checked arithmetic was already reachable in the static walk; there are no new entry points. The [read-only checker](../analysis/verify_cp0_ratio_smoothing.py) pins the stock image and witnesses the literal loads, updates, stack outputs and host examples.

```sh
python3 analysis/verify_cp0_ratio_smoothing.py unpacked.bin
```

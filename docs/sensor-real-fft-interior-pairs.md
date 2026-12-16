# Sensor real FFT: paired interior split and merge

[Русская версия](sensor-real-fft-interior-pairs.ru.md)

The local sensor real FFT uses one stored sin/cos table for both the forward split and inverse merge. The [forward packing](sensor-real-fft-forward-layout.md) and [inverse endpoint path](sensor-aec-tap-extraction.md) move the two real endpoints separately. This page traces the interior math only, including the fused operation order. It is an offline replay of selected register arithmetic, not execution of the full transform or evidence about active playback.

See also: [Sensor FFT ordered swaps and digit reversal](sensor-fft-permutation.md).

## Which pairs the loops read

For real length N and complex length M=N/2, each traversal reads positions k and M−k of its input work array while producing an output pair at position k. The forward loop starts at `0x00540eb0`; the inverse loop at `0x00540f5a`. The two input pointers advance by +8 and −8 bytes respectively (`0x00540f00/0x00540f04` and `0x00540fa6/0x00540faa`). In both loops the count starts at M−1 and the first coefficient comes from table index 1. The table pointer advances by +8 bytes at `0x00540efc/0x00540fa2`. The forward and inverse load their table pointer from the same size-selected object field `+0x14`.

The size-specific initializers remain the ones at `0x00540134` (N=128), `0x005400c4` (N=256) and `0x005400fc` (N=512). Their three directly referenced real split/merge tables are [already mapped](sensor-tables.md). Each entry is **sine first, cosine second**. Across all **445** interior indices of these tables, stored sine(k) numerically equals sine(M−k), and cosine(k) equals −cosine(M−k). At the self-paired midpoint both sides use the same stored zero cosine; the equality here is numerical, not a claim about a negative-zero sign bit.

| N | M | Real split/merge table | Max exact `abs(s*s+t*t−1)` over its stored pairs |
|---:|---:|---|---:|
| 128 | 64 | `0x2030158c` | ≈5.76843×10⁻⁸ |
| 256 | 128 | `0x2030178c` | ≈5.76843×10⁻⁸ |
| 512 | 256 | `0x20301b8c` | ≈6.70419×10⁻⁸ |

These deviations are calculated from the exact stored binary32 numbers. Matching mirrored table entries do not imply exact unit length or identical outputs after rounding.

## Arithmetic in instruction order

Let `(a,b)` be the real and imaginary inputs at k and `(c,d)` the ones at M−k. Let `(s,t)` be the sine and cosine at index k. `R` rounds a separate operation to binary32 with nearest-even for the examples. `fma` rounds the product plus addend once. The helper uses ordinary adds and subtractions for the pair sums/differences, fused operations for the two twiddle terms and separate multiplies by 0.5 for the final pair.

In the forward split, the real difference is **c−a** at `0x00540ec8`. The fused terms are applied at `0x00540ed4..0x00540ee4` before the half factors at `0x00540ee8/0x00540eec`.

```text
delta = R(c-a)
real  = fma(s, delta, R(a+c))
imag  = fma(t, delta, R(b-d))
sum_i = R(b+d)
real  = fma(t, sum_i, real)
imag  = fma(-s, sum_i, imag)
out   = (R(0.5*real), R(0.5*imag))
```

In the inverse merge, the difference reverses to **a−c** at `0x00540f72`. The real terms use fused subtractions at `0x00540f7e/0x00540f8a`; the imaginary sequence still adds the cosine term and subtracts the sine term. These values feed the following complex inverse, not the finished time-domain output.

```text
delta = R(a-c)
real  = fma(-s, delta, R(a+c))
imag  = fma(t, delta, R(b-d))
sum_i = R(b+d)
real  = fma(-t, sum_i, real)
imag  = fma(-s, sum_i, imag)
out   = (R(0.5*real), R(0.5*imag))
```

For ideal arithmetic, the mirror relation and unit condition s²+t²=1 make the split and merge inverse at these pair positions. The order and rounding above matter for the actual finite approximations. The per-pair 0.5 factors are not an extra transform-wide 1/N normalization.

## Midpoint and a finite round trip

At k=M/2 the two reads name the same input pair. The stored twiddle is exactly (1,0) in each of the three tables. For a finite example with pair (0.5, 0.75) the split returns (0.5, −0.75), and the merge returns (0.5, 0.75). This sign reversal is an interior midpoint property, not the handling of DC or Nyquist.

For N=512, take k=17 and M−k=239, with synthetic input pairs (0.5, −0.25) and (1.5, 0.75). The real and imaginary result words below are shown in pair order. The split path and then the merge path use the table values at both indices, not a freshly calculated angle.

| Stage | Pair at 17 | Pair at 239 |
|---|---|---|
| Input | `0x3f000000`, `0xbe800000` | `0x3fc00000`, `0x3f400000` |
| Forward split | `0x3fac8fb0`, `0xbd803e78` | `0x3f26e0a0`, `0x3f6ff831` |
| Inverse merge | `0x3f000000`, `0xbe800001` | `0x3fc00000`, `0x3f400000` |

The recovered first imaginary component differs by one binary32 step from its input. This example does not model the rest of the forward or inverse FFT, and it does not claim that these pairs occur during use. The [offline checker](../analysis/verify_sensor_real_fft_interior_pairs.py) verifies the two instruction orders, exact table properties and synthetic rounded examples against the pinned image without executing target code. No new typed spans or roots are claimed.

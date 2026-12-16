# Sensor AEC: initial partition weights

English | [Русский](sensor-aec-partition-weights.ru.md) · [AEC workspace](sensor-event-aec-workspaces.md) · [AEC core](sensor-aec.md) · [Local logarithmic and exponential approximations](sensor-base10-approximations.md)

The local echo-cancellation constructor in stock **1.1.0.90** builds a decreasing sequence of initial partition factors, then normalizes it to approximately 0.8 in total. The traced capture wrapper passes **one partition**, so its stored factor is just binary32 0.8. The multi-partition examples below describe the compiled loop and synthetic arithmetic, not additional stock callers or measured cancellation.

See also: [Sensor echo cancellation: updating partition weights](sensor-aec-adaptive-partition-scales.md).

## Decay word, not a division result

At `0x0054a902..0x0054a906` the capture wrapper passes 1 in the third argument. The core at `0x0054ba68` keeps that argument as `P` and stores it in `A+0x14`. For an ordinary positive `P`, the code at `0x0054bb9e..0x0054bc4e` builds a decay approximating `exp(-2.4/P)`. More precisely, it divides the stored negative exponent constant by `P` as binary32, clamps the lower bound to −126, and adds 1 to the negative fractional part computed with truncation toward zero. It does not evaluate a library exponential.

Let `R` be one binary32 rounding to nearest, ties to even. The form below preserves separate rounding at all operations; the last step converts to an unsigned integer toward zero, then **reinterprets the word** as binary32. The later `VLDR` at `0x0054bcfa` and `0x0054bda4` consumes those bits as the decay, not the numerical integer.

```text
z = max(R(exponent / R(P)), min_z)
t = R(R(z - trunc_toward_zero(z)) + 1)
value = R(R(R(R(z + d) + R(t*h)) + R(c/R(e-t))) * scale)
A[+0x6c] = uint32_trunc_toward_zero(value)
a = binary32_from_word(A[+0x6c])
```

| Symbol | Stored word | Direct load |
|---|---|---|
| exponent | `0xc05d9914` (≈ −3.462468147) | `0x0054bba2` |
| min_z | `0xc2fc0000` (−126) | `0x0054bbaa` |
| zero arm of positive-count selection | `0x00000000` | `0x0054bbb2` |
| c | `0x41ddd2fe` | `0x0054bbc0` |
| d | `0x42f28c51` | `0x0054bbc4` |
| e | `0x409af5f8` | `0x0054bbfa` |
| h | `0xbfbebc8d` | `0x0054bc10` |
| scale | `0x4b000000` (2²³) | `0x0054bc42` |

This is an approximate base-2 bit construction. Multiplying the stored exponent constant by ln(2) gives about −2.400000034, hence the exp shorthand. The zero word is loaded, but the positive-count `VSELGT` at `0x0054bbbc` selects 1 for the ordinary case in the pseudocode.

## Increasing sum, decreasing write order

The first word under `A+0x88` is seeded at `0x0054bca6` with `0x3f333333` (about 0.7), and `A+0x70` starts with that same rounded word. The high-to-low order applies **only** to normalization. Generation and summation run from the first partition to the last: the grouped loop `0x0054bcf4..0x0054bd98` processes four successor words at a time, and `0x0054bda0..0x0054be2c` handles the remaining one to three. Every multiplication uses the previous rounded word; every addition updates the rounded running total.

```text
q[0] = binary32(0.7)
total = q[0]
for p from 1 to P-1:
    q[p] = R(q[p-1]*a)
    total = R(total + q[p])
for p from P-1 down to 0:
    g[p] = R(R(q[p]*binary32(0.8))/total)
```

The normalization from `0x0054be30..0x0054bf24` starts at the end of the array, handling up to three tail words and then groups of four in decreasing order. It reads the 0.8 constant at `0x0054be46` / `0x0054beae`, separately rounds the multiplication and division, and writes the result in place. It does not replace the saved denominator as it overwrites the seeds.

| P | Decay word | Saved total | Normalized words, first to last |
|---:|---|---|---|
| 1 (traced caller) | `0x3db9ca40` | `0x3f333333` | `0x3f4ccccd` |
| 2 (synthetic) | `0x3e9a3500` | `0x3f692c26` | `0x3f1d651a 0x3e3d9ecf` |
| 4 (synthetic) | `0x3f0c7d00` | `0x3fb4903d` | `0x3ecb40e9 0x3e5f157d 0x3df4d95c 0x3d865e6d` |
| 5 (synthetic) | `0x3f1e67c0` | `0x3fd5b5bf` | `0x3eabba95 0x3e548582 0x3e038087 0x3da2bd3d 0x3d496581` |
| 7 (synthetic) | `0x3f35b1c0` | `0x400c57ff` | `0x3e82c040 0x3e39996d 0x3e03ba58 0x3dbafc6d 0x3d84b64e 0x3d3c6216 0x3d05b427` |

For P=1 the constructor still computes the decay word, but there is no successor seed to multiply by it. The listed totals are **before** normalization. For these five cases the normalized words sum to approximately 0.8, not necessarily exactly 0.8 in floating-point arithmetic.

## Where the factor actually enters DSP

The ordinary update call at `0x0054dbf0` uses the [same AEC state](sensor-aec.md). The helper reads the partition-factor base at `0x0054c638`. In the normal 512-point path, it first computes the packed complex product of the normalized previous residual and the conjugated reference at `0x0054c704..0x0054c74c` (separate products followed by sum or difference). At `0x0054c976..0x0054c97a` it selects the scalar `g[p]`, then multiplies the already-computed words by that scalar, as seen at `0x0054c998..0x0054c9dc`, before adding to the separate spectral weights under `A+0x40` at `0x0054ca2c` and following. `g[p]` is not itself a spectrum bin or an output gain.

For example, the synthetic interior-bin product `(3+4i)*conj(2+i)` is `10+5i`; applying the P=1 factor gives the binary32 pair `0x41000000` / `0x40800000` (8, 4) **before** addition to the prior weights. This example does not model an observed recording.

## Checked file span

The eight local binary32 words above occupy the half-open file range `[0x1d4b6c,0x1d4b8c)` (**32 bytes**). The adjacent alignment halfword is excluded. The 0.8 word at `[0x1d4f94,0x1d4f98)` was already mapped. No new code roots are claimed.

The [offline checker](../analysis/verify_sensor_aec_partition_weights.py) verifies the pinned image and direct load, constructor and consumer witnesses. It reproduces the example words with rational rounding without executing firmware.

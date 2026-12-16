# Playback dynamic EQ: analysis-band construction and shared history

English | [Русский](xip-deq-analysis-band-constructor.ru.md) · [Analysis biquad](upper-ram-deq-band-analysis.md) · [Output filter and workspaces](xip-playback-deq-workspaces.md) · [Stored three bands](xip-audio-tail.md#three-band-software-dynamic-eq)

In stock **1.1.0.90**, the three stored dynamic-EQ rows select type 8 for the **output** filter. The initializer instead builds every **analysis** row as type 5 and derives a different Q from the same frequency. Both width paths then reuse the same analysis history per band across consecutive lanes. None of this establishes an active route during listening.

## Analysis parameters are built separately

At `0x0c0de562..0x0c0de584` the initializer copies the stored type, gain, frequency and Q into a 16-byte output parameter row beginning at C+0xe0. Separately, the call at `0x0c0de59a..0x0c0de5c6` reads the original binary32 frequency twice in effect: its value is multiplied by the binary32 literal `0x3a83126f` for Q, and it is also truncated toward zero to the integer frequency passed to the builder. The low input type field and stored Q are not used in that call. It specifies immediate **5**, passes the configured rate, and advances the destination by **32 bytes** per band from C+0x144.

The existing table halfword `0x014f` at file `0x0c93ee` selects `0x0c0e1686`. The branch uses the verified sine and cosine wrappers `0x0c1b2fb0` and `0x0c1b2f28`. The gain argument initially loaded at `0x0c0de5a6` is replaced in the branch by the angle passed to sine; it is not part of this filter formula. For ordinary finite positive frequency, rate and Q, the order below (R32 rounds one binary32 operation) at `0x0c0e16a2..0x0c0e16f4` is:

```text
turn = f32(0x40c90fdb)
Q = R32(stored_frequency * f32(0x3a83126f))
theta = R32(R32(f32(trunc_i32(stored_frequency)) * turn) / f32(rate))
alpha = R32(R32(0.5 * native_sin(theta)) / Q)
recip = R32(1 / R32(1 + alpha))
a1 = R32(R32(-2 * native_cos(theta)) * recip)
a2 = R32(R32(1 - alpha) * recip)
b0 = R32(alpha * recip)
b1 = +0.0
b2 = -b0
```

The stores produce `[a1,a2,b0,b1,b2]` in increasing address order. The shared finishing path at `0x0c0e1528` passes count 1 to the [state clear](xip-type8-eq-coefficients.md#amplitude-bits-and-filter-coefficients), clearing the next three words without changing the feedback signs. This is the type-5 unity-center band-pass form in ideal arithmetic, not a second type-8 peaking filter. The result below uses the three stored frequencies at a **synthetic** design rate of 48,000 Hz with native trig modeled; the Q in the second column belongs to the output filter.

| f (Hz) | Stored output Q | Analysis Q | Angle | Analysis scratch words |
|---:|---:|---|---|---|
| 100 | 0.5 | `0x3dcccccd` | `0x3c567750` | `0xbff04103 0x3f608c8f 0x3d7b9b94 0x00000000 0xbd7b9b94` |
| 3,000 | 1 | `0x40400001` | `0x3ec90fdb` | `0xbfde552a 0x3f614d62 0x3d7594f5 0x00000000 0xbd7594f5` |
| 6,000 | 1 | `0x40c00001` | `0x3f490fdb` | `0xbfaaf23c 0x3f63824c 0x3d63eda6 0x00000000 0xbd63eda6` |

## One history per band, separate means per lane

In the width-24 branch, the next-lane back edge at `0x0c0de906..0x0c0de91e` returns to the loop whose setup at `0x0c0de88a` again points to C+0x144. The width-16 branch has the same structure at `0x0c0dec54..0x0c0dec6a` and `0x0c0debd8`. Neither tail clears the row between lanes. Thus a given band in the second lane uses its **already updated** D2/D1 from the first lane. Mean scratch rows advance by 24 bytes instead. The **output** descriptor array has a separate per-lane state pointer; its ownership does not imply per-lane analysis states.

In a finite host example using the 100 Hz row above, start both history words at zero. The first lane's normalized samples [0.25, 0] produce `0x3c7b9b94 0x3cec21c0`. The next lane's samples [−0.125, 0] then produce `0x3c902964 0x3bfdde98` with that retained state. Incorrectly resetting the row first would give `0xbbfb9b94 0xbc6c21c0`. This example illustrates the local ordering, not a measured correlation between physical channels.

## Checked file span

The half-open range `[0x0c660c,0x0c6610)` adds **4 bytes**: the directly loaded analysis-Q scale at `0x0c0de58a`. The existing table and trig operands are not counted again. No roots are added.

```sh
python3 analysis/verify_xip_deq_analysis_band_constructor.py unpacked.bin
```

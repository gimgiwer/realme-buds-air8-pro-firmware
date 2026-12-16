# Sensor transfer training: binary32 FIR accumulation

English | [Русский](sensor-training-fir-accumulation.ru.md) · [Transfer-training call path](sensor-aec.md#two-different-uses-of-the-same-core) · [Filter coefficient extraction](sensor-aec-tap-extraction.md) · [Runtime buffer geometry](sensor0-runtime.md#the-transfer-estimators-repeatable-fir-stage)

One conditional training step in stock **1.1.0.90** uses a private 240-tap float convolution. It is not the 160-tap exported coefficient bank. Its grouped output loop first forms rounded sums of eight taps; it does not run one fused sum across all 240 taps. A different loop for leftover output positions does use a single fused chain. The distinction affects ordinary finite arithmetic even though both loops have the same dot product in exact real arithmetic.

## State and distances from the newest sample

The nominal **32,000/240** row is selected at `0x004c1652..0x004c165a`. In that setup, `0x004c175e..0x004c1784` supplies 240 tap words, a 479-word workspace, and 240 as the block size to the FIR initializer at `0x00541fa8`. The workspace is `tap_count + block_size − 1` words and starts at zero.

For internal selector 3, `0x004c4802` reaches the transfer-training worker, which can refresh stored coefficients before entering the FIR. The refresh at `0x004c19ac..0x004c1a5c` reads extracted taps in descending order and writes the local coefficient array forwards. For extracted taps `g[0..239]`, this gives stored order `h[j] = g[239−j]`. The call at `0x004c1960` takes the locally prepared first input from `T+0x14`, writes a separate prediction block at `T[+0x5c]+4×240`, and passes it to the subtraction at `0x004c196c`. This is a training intermediate, not a lane replacement.

The worker at `0x00541b98` joins 239 retained words and the 240 incoming words, appending the new input in groups immediately before they are needed. Output `i` uses the 240 words starting at `S[i]` in this joined sequence. Thus `h[0]` multiplies the oldest sample and `h[239]` the newest. The state move at `0x00541efa..0x00541f5e` copies `S[240..479)` into its start: after the ordinary block, this is **new-input indices 1 through 239**, not 0 through 238.

## What actually rounds in each loop

In the nominal case there are 30 groups of eight output positions. For each of these positions the inner loop at `0x00541c98..0x00541e02` forms 30 separate partials of eight taps. The first product in each partial is **tap 1 within that chunk**, separately rounded by `VMUL.F32` (e.g. `0x00541cac`). Tap 0 is fused into that product next (`0x00541cee` for the first output), then taps 2–7 are fused in order. Separate `VADD.F32` instructions at `0x00541de2..0x00541dfe` add these partials to the eight running accumulators. At `0x00541e5c..0x00541e78` the eight results are stored consecutively.

There is no leftover output position in the nominal block. The ordinary scalar remainder for other block counts at `0x00541ed6..0x00541eea` instead starts at zero and fuses taps in stored order, with no eight-term partial sums. The two paths, illustrated for a tap count divisible by eight, are:

```text
grouped(i):
    y = 0
    for j in 0, 8, ..., 232:
        a = R32(h[j+1] * S[i+j+1])
        for k in [0, 2, 3, 4, 5, 6, 7]:
            a = FMA32(h[j+k], S[i+j+k], a)
        y = R32(y + a)
    return y
scalar(i):
    y = 0
    for j in 0..239:
        y = FMA32(h[j], S[i+j], y)
    return y
```

## Synthetic comparisons

These fixtures hold the filter and state fixed and compare both arithmetic orders on **the same** sample window. They are not headset captures or claims about a particular learned filter.

| Nonzero terms in a 240-tap window | Grouped result | Scalar chain |
|---|---|---|
| `h[0] = 1−2⁻²³`, `S[0] = 1+2⁻²³`; `h[1] = 1`, `S[1] = −1` | `0xa8800000`, −2⁻⁴⁶ | `0x00000000`, 0 |
| Unit samples with `h[0] = 1`, `h[8] = 2⁻²⁴`, `h[9] = −1` | `0x33800000`, 2⁻²⁴ | `0x00000000`, 0 |

In the first case the second term seeds −1 exactly, and fusing the first term reveals the small residual. In the scalar chain the first product rounds to 1 before cancellation. In the second case the grouped loop preserves the half-ULP term inside its second partial; the scalar chain rounds it away when it is added to 1.

A separate indexing example uses only extracted taps `g[0]=1` and `g[239]=2`. From zero history and a block containing 1 through 240, output indices 0, 238 and 239 are **1, 239 and 242**. With the next block beginning at 241, its first output is **245**, using retained sample 2 with coefficient 2. This tests old/new sample alignment independently of the rounding cases.

The [offline checker](../analysis/verify_sensor_training_fir_accumulation.py) verifies the relevant instructions, already typed zero seed, and finite examples on the pinned input. It adds no data ranges or code roots and does not run firmware.

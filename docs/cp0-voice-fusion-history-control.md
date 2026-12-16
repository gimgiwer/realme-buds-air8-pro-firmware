# CP0 voice fusion: window magnitudes, history ratios and phase control

English | [Русский](cp0-voice-fusion-history-control.ru.md) · [History update gate](cp0-voice-nominal-math.md) · [Downstream phase selection](cp0-voice-bin-kernels.md)

The enabled local fusion worker in stock **1.1.0.90** derives four scalar observations from two input spectra, optionally updates four histories, then derives a phase-control scalar from just the first ratio. This is finite local arithmetic, not a physical level, acoustic response or claim about an active setting.

See also: [CP0 postfilter: smoothing 40 spectral groups](cp0-postfilter-run-smoothing.md).

## Two windows, one divisor

The call `0x0020738c` enters `0x00206278`; let **X** be its first spectrum in r1 and **Y** its alternate spectrum in r2. The worker loads the common unsigned count **N** from C+`0x00` and converts it to binary32 (`0x002062a2..0x002062aa`). It reads three bound words from C+`0x0c`, C+`0x10`, C+`0x14` in the same two-pass loop. In the first pass the inclusive interval is `[L,M]`, in the second `[M+1,H]`; the second does not repeat bin M.

Each pass starts one power sum per spectrum at positive zero. It takes the square root of the finished sum **before** dividing by the separately converted **full count N**, not by the number of bins in that interval. For initialized nonempty windows and positive N this is neither window RMS nor a mean of per-bin magnitudes:

```text
sum = fold_b32_add(+0, FMA32(re,re,b32(im*im)) for each bin in the window)
observation = b32(sqrt32(sum) / b32(unsigned(N)))
```

| Inclusive window | Observation slots |
| --- | --- |
| `[L,M]` | C+`0x28` for X, C+`0x2c` for Y |
| `[M+1,H]` | C+`0x30` for X, C+`0x34` for Y |

For example, use synthetic N=64, windows [4,5] and [6,7], and put X[4]=(3,4), Y[5]=(0,2), X[6]=(0,4) and Y[7]=(3,4) with other pairs zero. The four observations are **5/64, 2/64, 4/64, 5/64**, in slot order. No bin frequencies are assigned.

## Optional history update and the ratio-to-control map

The already checked [history gate](cp0-voice-nominal-math.md) requires the mean of the separate 29 scalar inputs < 0.25, no such entries > 0.4 and a separate caller flag of zero. On that path `0x0020651e..0x00206592` squares each of the four current observations and updates its C+`0x18`..C+`0x24` history. With **α** read from the parameter block at +`0x04`, the update is `FMA32(old,alpha,b32(b32(observation*observation)*b32(1.0-alpha)))`. The other paths retain these histories for the ratio calculation.

At `0x0020638a..0x002063f4`, let **h0..h3** be those latest four histories in address order. Both pairwise ratios add the same `eps` before division and cap the result above at 1. Only the first ratio's complement supplies the scalar at C+`0x40`:

```text
r0 = min(1.0,b32(h1 / b32(h0+eps)))
r1 = min(1.0,b32(h3 / b32(h2+eps)))
C[+0x38] = r0
C[+0x3c] = r1
c = max(+0,b32(1.0-r0))
C[+0x40] = 1.0 if c >= crossover else c
```

`b32`, `sqrt32` and `FMA32` are the rounded binary32 operations. Here `eps` is `0x1e3ce508` (about 1e-20) and `crossover` is exactly `0x3f4ccccd` (about 0.8). Equality takes the snap to 1. For a finite host example with h0=h2=1, h1 with word `0x3e4ccccd`, and h3=2, r0 is the h1 word, r1 is capped to 1 and c is exactly the crossover: the control is 1. With only h1 changed to 0.25, c is 0.75 and does not snap. Changing h3 alone changes r1 where its cap allows but does not change this control.

The [later phase worker](cp0-voice-bin-kernels.md) checks C+`0x40` against a **different, strict threshold of 0.5** before testing the bin index. The inclusive 0.8 comparison above is not that selection, and the second stored ratio does not replace the first one in this scalar calculation.

| Stock witness | Local evidence |
| --- | --- |
| `0x002062a2..0x00206338` | Separate power sums, adjacent inclusive windows, sqrt then shared divisor and four observation stores. |
| `0x0020651e..0x00206596` | Four squared observations and retained history updates when the existing gate succeeds. |
| `0x0020638a..0x002063f4`, `0x002064f4..0x00206500` | Two capped ratios, positive-zero floor and inclusive snap, then distinct downstream comparison. |

The instructions and scalar words above were already mapped. No new data ranges or code roots are claimed. The [read-only checker](../analysis/verify_cp0_voice_fusion_history_control.py) pins the stock image and witnesses the finite examples.

```sh
python3 analysis/verify_cp0_voice_fusion_history_control.py unpacked.bin
```

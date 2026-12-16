# Sensor FIR: full coefficient convolution and retained prefix

English | [Русский](sensor-fir-coefficient-convolution.ru.md) · [FIR signal staging](sensor-fir-signal-path.md) · [240-tap quantization](sensor-fir-quantization.md) · [Separate training FIR](sensor-training-fir-accumulation.md)

A conditional initializer in stock **1.1.0.90** convolves two 240-word float **coefficient arrays**, writes all 479 results into a temporary buffer, then copies only **the first 240 results**. This is not a convolution of two PCM blocks and not the runtime training FIR's eight-term accumulation. It does not show that the optional initializer ran on a particular device.

## Three adjacent arrays and a separate temporary

Let C be the configuration base passed to the FIR constructor at `0x0054a07c`. It is kept in r6 at `0x004c2f98`; `0x004c3038` also forms C+0x9ec in fp. The word tested at `0x004c353c..0x004c3540` is therefore `(C+0x9ec)+0x7e0 = C+0x11cc`. If it is zero, this whole convolution and copy are skipped. The nonzero branch requests `0x77c` bytes for a temporary and sets up the call in `0x004c354e..0x004c355c`.

| Offsets from C | Role in this branch | Size |
|---|---|---:|
| `[0x68c,0xa4c)` | Second input B | 240 words |
| `[0xa4c,0xe0c)` | Destination for the retained prefix | 240 words |
| `[0xe0c,0x11cc)` | First input A | 240 words |
| `0x11cc` | Separate word tested before the temporary is requested | 1 word |

The array intervals touch but do not overlap. The helper at `0x0054ee98` receives A, B and their counts in the first four arguments; the temporary destination is the fifth argument. The output count is A's length plus B's length minus one (`0x0054eea0..0x0054eea6`), so 479×4=1,916 bytes matches the request. The constructor copies only 240 words from the temporary via `0x004c3560..0x004c3568`, then calls the local release callback.

## Accumulation order

The helper visits output indices in ascending order. It seeds each output with positive zero at `0x0054eef6..0x0054ef06`. For output k, the four-way inner group at `0x0054ef1c..0x0054efa2` visits A in ascending order while B's paired index decreases. It performs a multiply then a separate add for each accepted pair. The lower and upper comparisons on the B index skip terms outside its supplied length; they do not supply stored padding words.

```text
for k in 0..478:
    s = +0.0
    for j in 0..239:
        if 0 <= k-j < 240:
            s = R32(s + R32(A[j] * B[k-j]))
    temp[k] = s
C.retained[0:240] = temp[0:240]
```

With two 240-word inputs, the number of arithmetic terms per output goes from 1 to 240 and back down to 1. There are **57,600** matched products in the full calculation: **28,920** contribute to the prefix and **28,680** to the discarded suffix. These are counts from the loops, not runtime timing.

## Finite synthetic checks

With A[0]=1, A[239]=2, B[0]=3 and B[239]=4, and everything else zero, the only nonzero outputs are:

| Output index | Result | Copied into the constructor destination? |
|---:|---:|---|
| 0 | 3 | Yes |
| 239 | 10 | Yes |
| 478 | 8 | No |

A second fixture takes A[0]=0.0625, A[1]=0.625, B[0] from word `0x3fc00001` and B[1]=1. For output index 1, the separate product and add produce `0x3f800000`. Substituting a single FMA for the second multiplication/addition would instead yield `0x3f800001`. Neither fixture uses the actual coefficient contents or measures an acoustic response.

## Checked file span

The half-open range `[0x1d7f0c,0x1d7f10)` holds positive zero, directly loaded at `0x0054eecc` for the output accumulators. This adds **4 typed bytes** without adding a code entry. The [offline checker](../analysis/verify_sensor_fir_coefficient_convolution.py) checks the conditional call, counts, prefix copy, positive-zero load and finite arithmetic on the pinned image without running firmware.

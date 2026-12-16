# CP slot 8: LHDC v5 window coefficient quantization

English | [Русский](cp8-window-coefficient-quantization.ru.md) · [Synthesis overview](cp8-dsp-code.md) · [Windowed overlap](cp8-overlap-reconstruction.md)

Firmware **1.1.0.90** generates a window of signed 32-bit coefficients once during local synthesis setup. The window length is separate from the output count. The angle is formed in binary32, the two sine calls and the products between them use binary64, and the result is narrowed before quantization. These are stored-at-runtime coefficients, not output PCM or negotiated codec settings.

## Setup chooses the length and destination

On the checked setup at `0x002047a8`, the rate parameter F and block parameter K are read at `0x002047b0`. For K=50, `0x002048fc..0x00204900` selects the seeds 96 and 20 at `0x00204986..0x0020498a`. If F is not 44,100, `0x00204942..0x0020494e` replaces the width seed with `floor(F × 20 / 10000)` (ordinary positive arithmetic). If F is 44,100, `0x00204a2c..0x00204a30` instead keeps the seed W=96 and supplies 48,000 to the following count calculation. Setup stores W at decoder `+0x28` and `P = floor(F_effective × K / 10000)` at `+0x24`.

| Synthetic setup parameters F, K | Output count P | Transform length N=2P | Window width W | Coefficient store footprint |
| --- | ---: | ---: | ---: | ---: |
| 44,100, 50 | 240 | 480 | 96 | 384 bytes |
| 48,000, 50 | 240 | 480 | 96 | 384 bytes |
| 96,000, 50 | 480 | 960 | 192 | 768 bytes |
| 192,000, 50 | 960 | 1,920 | 384 | 1,536 bytes |

These are examples of the setup arithmetic, not rates observed on a connection or proof that all pass every other check. In particular, the later dispatch appears to have seed 120 for K=75 or K=100, but the earlier checks at `0x002047d4..0x002047de` reject both at this entry. That seed does not prove a selectable mode.

At `0x002049aa..0x002049ae`, setup loads P and W and doubles P. It fetches the window destination from workspace pointer slot 25 at `0x002049d2..0x002049de`, then passes that pointer, N and W at `0x002049fe` into `0x00207040`. The callee writes W at state `+4` and the destination at `+0x20` (not the same offsets as in the decoder). The positive width loop at `0x0020724c..0x00207310` starts with i=0 and writes one word at `destination+4*i` per iteration until i=W. No additional mirror is stored during this loop; the same buffer is later read in both directions.

## Ordered mixed-precision calculation

Here `f32` and `f64` denote the individual binary32 and binary64 operations, not a single final rounding. `sin64` denotes the linked double-precision sine routine, not a promise of host-library bit equality. The two π/2 operands have the **same numerical value**: the binary64 constant is an exact widening of the binary32 one, not a separately rounded π/2.

```c
float a = f32(f32(f32((float)i + 0.5f) * half_pi32) / (float)W);
double s = sin64((double)a);
double u = f64(f64(s * half_pi64) * s);
float v = f32(sin64(u));
int64_t q = trunc_to_i64(f32(v * 2147483648.0f));
win[i] = saturate_to_i32(q);
```

The angle is formed at `0x0020728e..0x00207296`. The float widening goes through `0x002bba1c`; both calls to sine go through `0x00209370` to Main XIP `0x0c1b2e80`. The two multiply calls at `0x002072b8` and `0x002072c0` actually compute **(s × π/2) × s** in that order. The previously documented square-first form is algebraically equivalent, but not an assertion of the same intermediate rounding. Narrowing through `0x002bc090` precedes the multiply by `2^31` at `0x002072d8`; `0x002bc41c` returns the truncated signed 64-bit value before the caller compares with the signed 32-bit bounds. The stored upper and lower words are `0x7fffffff` and `0x80000000`. No bias of ½ is added at the integer conversion; the ½ in the code shifts the **angle's index** only.

Independent of the sine approximation, feeding the quantizer v=0.5 produces `0x40000000`, the largest binary32 below +1 produces `0x7fffff80`, and +1 would yield `2^31` before it is capped at `0x7fffffff`. These are synthetic inputs to the quantizer, not measured window coefficients. For W=96 the checker also reproduces the first and last **inner angle** words (`0x3c060a92`, `0x3fc803c5`) without evaluating either sine.

## Consumer and byte-map boundary

The ordinary local call at `0x002058d6` passes third argument 1 to `0x002073a0`. The worker fetches state `+0x20` at `0x002073c8` and uses both forward and reverse reads as operands of the signed `SMULL`/`SMLAL` pair at `0x00207b12` and `0x00207b1c`. [The overlap proof](cp8-overlap-reconstruction.md) shows that the sum contributes bits 31–62 of the 64-bit product sum. That operation is distinct from generating the coefficients or selecting a PCM word format.

The divide-by-10,000 word at `0x03d768` and numeric literals at `[0x040090,0x040098)` and `[0x0400a0,0x0400a8)` were already documented. This pass adds no byte-map annotations or roots. **Reproduce:** `python3 -B analysis/verify_cp8_window_coefficient_quantization.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp8_window_coefficient_quantization.py) pins the stock image, static operations and synthetic arithmetic; it does not run firmware.

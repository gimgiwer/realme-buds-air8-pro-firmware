# Main RAM2 binary64 sine and cosine kernels

[Русская версия](ram2-f64-trig-kernels.ru.md)

The stock 1.1.0.90 image has separate sine (`0x0c1b2e80`, Main XIP) and cosine (`0x002c05d0`, Main RAM2) wrappers, but both use the same [finite argument reducer](ram2-f64-medium-angle-reduction.md) and the same two RAM2 kernels. This is the ordinary finite path used by the local [CP8 twiddle generator](cp8-generated-twiddles.md). The formulas below describe the instruction order and selected offline host examples, not measured execution or a promise of bit-for-bit agreement with host `sin`/`cos`.

## Finite wrapper dispatch

The wrappers compare the absolute binary64 **high word**, not the whole input, with `0x3fe921fb` (`0x002c05d4..0x002c05dc`, `0x0c1b2e84..0x0c1b2e8c`). The direct branch passes the angle as `x`, literal positive zero as `y`, and a zero tail flag to sine (`0x0c1b2ede..0x0c1b2ee4`); cosine branches with the two values at `0x002c0620..0x002c0624`. The normal reduced branch obtains two binary64 words `x,y` and a signed quadrant `n` from `0x002c0a88`: cosine calls it directly at `0x002c05fe`, sine calls it via `0x0c1b2eae` → `0x0c1b5da0`. The other XIP veneers `0x0c1b6420` and `0x0c1b63d0` target the sine and cosine kernels respectively.

Reduced dispatch (`0x002c0602..0x002c0660`, `0x0c1b2eb2..0x0c1b2f14`) masks `n` with `3`, passes a nonzero tail flag when it calls the sine kernel, and implements a minus by toggling the result sign bit. The two wrappers each select only their own result; the table aligns the two decision trees.

| `n & 3` | Sine result | Cosine result |
| ---: | --- | --- |
| 0 | `Ksin(x,y,1)` | `Kcos(x,y)` |
| 1 | `Kcos(x,y)` | `−Ksin(x,y,1)` |
| 2 | `−Ksin(x,y,1)` | `−Kcos(x,y)` |
| 3 | `−Kcos(x,y)` | `Ksin(x,y,1)` |

## Ordered kernel arithmetic

`Ksin` begins at `0x002c08f8`, `Kcos` at `0x002c0678`. For tiny finite `x` whose absolute high word is below `0x3e400000` and signed integer conversion is zero, they return `x` (including negative zero) or `1.0`, respectively. Those returns (`0x002c0a42`, `0x002c088e`) do not use `y`. The formulas describe the other ordinary finite cases: each `+`, `−`, and `*` is a separate binary64 operation (RAM2 helper calls, not fused multiply-add). `H(x)` means the absolute binary64 high word; `hiword(w)` means a binary64 value with upper word `w` and an all-zero lower word.

`Ksin` uses the six positive coefficient magnitudes `S1..S6` from `0x0124d8..0x01250c`. It saves `v = x*z` before the Horner chain (`0x002c092e..0x002c0990`), then uses either the zero-flag return (`0x002c0a0e..0x002c0a30`) or the compensated tail order (`0x002c099e..0x002c09fc`).

```text
z = x*x; v = x*z
r = z*S6 - S5; r = z*r + S4; r = z*r - S3; r = z*r + S2
if tail == 0: return x + v*(z*r - S1)
return x - ((z*(0.5*y - v*r) - y) + v*S1)
```

`Kcos` uses the six coefficients at `0x012328..0x012358`: `C6` is already negative and `C1..C5` are stored positive. The normal polynomial route is `0x002c0776..0x002c07ea`. The high-word comparisons at `0x002c07ee..0x002c07fc` choose the correction terms, not different polynomial coefficients. In the middle branch the subtraction `0x200000` is **from the integer high word**; the final branch uses two stock values that are exactly `0.28125` and `0.71875`. The tail product `x*y` is ordinary multiplication, then subtraction from `z*r`.

```text
z = x*x
p = z*C6 + C5; p = z*p - C4; p = z*p + C3; p = z*p - C2; p = z*p + C1
r = z*p
if H(x) <= 0x3fd33332:
    a = 1.0; h = 0.5*z
else:
    if H(x) <= 0x3fe90000:
        q = hiword(H(x) - 0x200000); a = 1.0 - q
    else:
        q = 0.28125; a = 0.71875
    h = 0.5*z - q
return a - (h - (z*r - x*y))
```

## Host examples

These are binary64 result bits reconstructed with separate host operations. The two `n=0, x=0.5` rows test the reduced kernel interface directly; supplying the synthetic `y=2^-54` moves both example results by one representable step. The final row feeds the checked reducer words `0x3fd41b2f5110b461` and `0x3c5a626331000000` for the CP8 `R=240, j=48` angle into the kernels. The verifier pins these inputs and the two results. No special-value or large-angle path is characterised here.

| Path | Input | Sine binary64 | Cosine binary64 |
| --- | --- | --- | --- |
| Direct, tiny | `−0.0` | `0x8000000000000000` | `0x3ff0000000000000` |
| Direct, cosine first branch | `0.25` | `0x3fcfaaeed4f31577` | `0x3fef01549f7deea1` |
| Direct, cosine middle branch | `0.65` | `0x3fe35dafe193d7ab` | `0x3fe97984baf498c2` |
| Direct, cosine last branch | `0.784` | `0x3fe6988399beeaba` | `0x3fe6a8b64d225980` |
| Reduced, synthetic | `n=0, x=0.5, y=0` | `0x3fdeaee8744b05f0` | `0x3fec1528065b7d50` |
| Reduced, synthetic | `n=0, x=0.5, y=2^-54` | `0x3fdeaee8744b05f1` | `0x3fec1528065b7d4f` |
| Reduced, CP8 example | `n=−1, R=240, j=48` | `0xbfee6f0e1911810f` | `0x3fd3c6ef137a219f` |

## Checked file spans

Five newly classified spans total 36 bytes. The two numeric pools already in the [RAM2 map](ram2-map.md), `0x012328..0x01237c` and `0x0124d8..0x01250c`, are reused, not counted again. This changes neither the firmware nor the code-candidate roots.

| Unpacked bytes | Witness |
| --- | --- |
| `0x0120f0..0x0120fc` | Cosine's zero tail and direct-branch high word |
| `0x19af18..0x19af24` | Sine's zero tail and direct-branch high word |
| `0x19ddac..0x19ddb0` | Thumb target `0x002c0a89` for the reducer veneer |
| `0x19e3dc..0x19e3e0` | Thumb target `0x002c0679` for the cosine-kernel veneer |
| `0x19e42c..0x19e430` | Thumb target `0x002c08f9` for the sine-kernel veneer |

```sh
python3 analysis/verify_ram2_f64_trig_kernels.py /path/to/unpacked.bin
```

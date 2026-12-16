# XIP binary32 trigonometry used by dynamic EQ

[Русская версия](xip-f32-eq-trig-kernels.ru.md)

In stock 1.1.0.90 the dynamic-EQ type-8 coefficient branch sends the same normalized angle to two Main XIP binary32 wrappers. Their sine and cosine kernels use hardware floating-point **fused** operations, unlike the [separately rounded binary64 kernels](ram2-f64-trig-kernels.md). This is local coefficient arithmetic, not evidence that a specific preset or sample rate is active.

See also: [Angle reduction in the binary32 EQ path](xip-f32-medium-angle-reduction.md).

## Angle and finite dispatch

The branch at `0x0c0e17f0` reads the stock binary32 turn constant `0x40c90fdb` (an approximation of `2π`). It converts the two signed integers to binary32, multiplies the frequency by that constant, then divides the rounded product by the converted sample rate (`0x0c0e17f4..0x0c0e1800`). The saved `s19` angle reaches sine (`0x0c0e1808` → `0x0c1b2fb0`) and cosine (`0x0c0e188a` → `0x0c1b2f28`).

Both wrappers test the absolute binary32 bit word against `0x3f490fd8`. At or below it, each sends `(x,+0)` to its own kernel and sine sets the tail flag to zero (`0x0c1b2ff8..0x0c1b2ffe`, `0x0c1b2f6e..0x0c1b2f72`). The ordinary reduced path calls `0x0c1b303c` (`0x0c1b2fd0`, `0x0c1b2f48`), obtains `x,y` and a signed `n`, and chooses by `n & 3`. The sine kernel always gets flag `1` when reached from a reduced wrapper. Each wrapper computes only its own result; the table aligns their choices.

| `n & 3` | Sine result | Cosine result |
| ---: | --- | --- |
| 0 | `Ksin(x,y,1)` | `Kcos(x,y)` |
| 1 | `Kcos(x,y)` | `−Ksin(x,y,1)` |
| 2 | `−Ksin(x,y,1)` | `−Kcos(x,y)` |
| 3 | `−Kcos(x,y)` | `Ksin(x,y,1)` |

## Exact kernel arithmetic

`Ksin` begins at `0x0c1b4270`, `Kcos` at `0x0c1b3af0`. For finite inputs whose absolute word is below `0x32000000` and whose signed integer conversion is zero, they return `x` and `1.0` respectively, without using `y`. Otherwise `RN32` below means one binary32 rounding per indicated operation. `FMA(a,b,c)` means a single binary32 rounding of `a*b+c`; on the `VFNMS` path, the effective operation is `a*b−old`, not `old−a*b`. Coefficients in both formulas are the **signed stored** values in their file order.

For sine, `S6..S2` feed the common Horner chain at `0x0c1b4288..0x0c1b42b0`. The zero-tail branch uses the stored negative `N1`; the nonzero branch instead loads the positive `P1`. They are opposite bit patterns except for the sign (`0xbe2aaaab` / `0x3e2aaaab`). In the nonzero branch, `v*r` rounds separately before the three fused steps (`0x0c1b42c4..0x0c1b42dc`).

```text
z = RN32(x*x); v = RN32(x*z)
r = FMA(z,S6,S5); r = FMA(z,r,S4); r = FMA(z,r,S3); r = FMA(z,r,S2)
if tail == 0: return FMA(v,FMA(z,r,N1),x)
d = FMA(y,0.5,-RN32(v*r))
d = FMA(z,d,-y)
d = FMA(v,P1,d)
return RN32(x-d)
```

For cosine, `C6..C1` feed the five fused Horner steps in `0x0c1b3b58..0x0c1b3b8c`. Put `W = abs_bits32(x)`. In the first branch (`W <= 0x3e999999`) the half-square subtraction is fused with `−t`. In the other branches, `0.5*z−q` is fused instead, then `t` is subtracted separately. In the middle branch, `0x1000000` is subtracted from the **bits** of the absolute input, so it lowers the exponent by two in this branch's normal domain. The largest branch uses exact `0.28125` and `0.71875` (`0x0c1b3bc2..0x0c1b3bca`).

```text
z = RN32(x*x)
p = FMA(z,C6,C5); p = FMA(z,p,C4); p = FMA(z,p,C3); p = FMA(z,p,C2); p = FMA(z,p,C1)
r = RN32(z*p); t = FMA(z,r,-RN32(x*y))
if W <= 0x3e999999: return RN32(1.0-FMA(0.5,z,-t))
if W <= 0x3f480000:
    q = float_from_bits(W-0x1000000); a = RN32(1.0-q)
else:
    q = 0.28125; a = 0.71875
return RN32(a-RN32(FMA(0.5,z,-q)-t))
```

## Host-only examples

Using a synthetic `Fs=48000`, these examples use the file-backed angle constant and separate or fused rounding in the order above. All four are below the wrapper cutoff; the last three cover each cosine correction branch. At `1175`, replacing the sine fused steps with separate multiply/add produces `0x3e1ce0d6`, one representable step below the documented `0x3e1ce0d7`. For the reduced sine-kernel interface alone, synthetic `x=0.5` with `y=0` or `y=2^-24` gives `0x3ef57744` or `0x3ef57745`. These are reconstructions on host numbers, not measurements or a substitute for the argument reducer.

| Synthetic frequency | Angle bits | Sine bits | Cosine bits |
| ---: | --- | --- | --- |
| 1175 | `0x3e1d7f9f` | `0x3e1ce0d7` | `0x3f7cfa59` |
| 2000 | `0x3e860a92` | `0x3e8483ee` | `0x3f7746ea` |
| 5000 | `0x3f278d37` | `0x3f1bd7cb` | `0x3f4b1934` |
| 5985 | `0x3f488f2c` | `0x3f34a9de` | `0x3f355fda` |

## Checked file spans

Five nonoverlapping spans contribute 80 newly classified bytes. No code roots or firmware bytes change. The argument reducer itself, large or special inputs, and the complete EQ coefficient transfer are outside this page.

| Unpacked bytes | Witness |
| --- | --- |
| `0x0c97cc..0x0c97d0` | EQ turn constant before division by the converted sample rate |
| `0x19afa8..0x19afb0` | Cosine wrapper's exact bit cutoff and zero tail |
| `0x19b034..0x19b03c` | Sine wrapper's exact bit cutoff and zero tail |
| `0x19bbd4..0x19bbf4` | Six cosine coefficients and the two correction thresholds |
| `0x19c2e4..0x19c300` | Five shared sine Horner coefficients and two branch-specific signed coefficients |

```sh
python3 analysis/verify_xip_f32_eq_trig_kernels.py /path/to/unpacked.bin
```

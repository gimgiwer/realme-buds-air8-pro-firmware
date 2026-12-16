# Dynamic-EQ type-8 coefficients and installed word order

[Русская версия](xip-type8-eq-coefficients.ru.md)

In stock 1.1.0.90 one normal path from the [dynamic-EQ worker](xip-dynamic-eq-gain-update.md) constructs a normalized five-word biquad row. This page traces filter **type 8**, the builder's coefficient and state layout, and the worker's subsequent reorder. It describes an internal argument and a synthetic host calculation, not a user-visible gain setting or which filter is active on hardware.

See also: [Dynamic EQ sample order and filter state](upper-ram-deq-output-biquad.md).

See also: [EQ types 9 and 10: coefficient rounding](xip-type9-type10-eq-coefficients.md).

## Call and angle

The caller builds the output at `sp+0x20` and calls `0x0c0e13c4` at `0x0c0de95c`. Respectively, it passes the rate word from the context, a frequency obtained by signed truncation, the type byte, the working gain scalar `g`, and the band argument `Q` into the builder (`0x0c0de940..0x0c0de95c`). The guarded table subtracts 2 from the type and limits the index to 8. The type-8 index is 6: the [already mapped dispatch row](xip-audio-state-islands.md) at `0x0c93f4` contains halfword `0x0204`, selecting `0x0c0e17f0` from the PC base `0x0c0e13e8`.

The angle is formed with the exact binary32 turn literal `0x40c90fdb` and separate multiply and divide, as in the [binary32 trig report](xip-f32-eq-trig-kernels.md). Its saved word feeds the sine at `0x0c0e1808` and the cosine at `0x0c0e188a`; the wrappers can invoke the same [finite argument reducer](xip-f32-medium-angle-reduction.md). The builder uses the returned `s=sin(θ)` and `c=cos(θ)` without replacing either by a host library result.

## Amplitude bits and filter coefficients

The code scales `g` into a base-2 proxy argument, then uses a rational mantissa approximation (`0x0c0e1814..0x0c0e1882`). The sign compare uses the **unclamped** `u0`; the floor at `−126.0` affects `u`. A negative `u0` adds `1.0` to the fractional term after truncation, even for an exact negative integer. After the final scale and unsigned conversion, the same VFP register bits are used as binary32 `A` at `0x0c0e188e`, not converted back from an unsigned integer's numerical value. The documented branch covers finite nominal inputs only.

Each `RN32` indicates one binary32 rounding. `FMA(a,b,c)` means one rounding of `a*b+c`; `f(word)` reinterprets a raw binary32 word. There is no unobserved rescaling between the amplitude conversion, `α`, and the five stores.

```text
u0 = RN32(g*f(0x3daa152d)); u = max(u0,-126.0)
v = RN32(RN32(u-RN32(trunc_i32(u))) + (1.0 if u0 < 0.0 else 0.0))
w = RN32(RN32(f(0x41ddd2fe)/RN32(f(0x409af5f8)-v)) + RN32(u+f(0x42f28c51)))
a_word = trunc_u32(RN32(FMA(-v,f(0x3fbebc8d),w)*8388608.0))
A = f(a_word)

α = RN32(RN32(0.5*s)/Q)
t = RN32(α/A); d = RN32(1.0/RN32(1.0+t))
a1 = RN32(RN32(-2.0*c)*d); a2 = RN32(RN32(1.0-t)*d)
b0 = RN32(FMA(α,A,1.0)*d); b1 = a1; b2 = RN32(FMA(-α,A,1.0)*d)
```

At `0x0c0e18c6..0x0c0e18d6` the scratch row in increasing address order is `[a1,a2,b0,b1,b2]`. The equal `b1` and `a1` words come from the same register. The builder's common tail passes count `1` at `0x0c0e1532`, then branches through veneer `0x0c1b5840` to `0x0035ed68`. That helper clears only the three tail/state words `+0x14,+0x18,+0x1c` in this one scratch row. Back in the worker, `0x0c0de960..0x0c0de990` copies just five words into its separate 20-byte-per-band array at `[b0,b1,b2,−a1,−a2]`. The two explicit negations are part of the installed representation, not a second filter calculation.

## Host-only examples

Each row uses synthetic `Fs=48000`, `Q=0.75`, and the pinned binary32 operations of the ordinary branch. The third row enters the common reducer (`n=1`); the others use the wrappers' direct paths. The zero-gain example gives `A=1.0` and equal numerator and denominator words in that fixture (with the installed signs shown), not a claim about a stock preset or a measured response.

| Frequency, `g` | Angle bits | `A` bits | Installed words `[b0,b1,b2,−a1,−a2]` |
| --- | --- | --- | --- |
| 2000, +6 | `0x3e860a92` | `0x3fb4ce40` | `0x3f8dde26 0xbfdc5c09 0x3f2c87c6 0x3fdc5c09 0xbf484412` |
| 2000, −6 | `0x3e860a92` | `0x3f353c40` | `0x3f66f9f9 0xbfc6d1cb 0x3f34b094 0x3fc6d1cb 0xbf1baa8c` |
| 8000, +6 | `0x3f860a92` | `0x3fb4ce40` | `0x3fa4f67c 0xbf35b94e 0x3e06169c 0x3f35b94e 0xbed6e53d` |
| 2000, 0 | `0x3e860a92` | `0x3f800000` | `0x3f800000 0xbfd2e393 0x3f34a819 0x3fd2e393 0xbf34a819` |

## Checked file spans

Two new spans total 36 data bytes. The earlier type table, turn constant and already mapped upper-RAM state clear are not counted again. This changes neither firmware bytes nor the code-candidate roots.

| Unpacked bytes | Witness |
| --- | --- |
| `0x0c97d0..0x0c97f0` | Eight exact binary32 words in the type-8 amplitude path, all directly loaded |
| `0x19d84c..0x19d850` | Thumb pointer `0x0035ed69` for the one-row state clear |

```sh
python3 analysis/verify_xip_type8_eq_coefficients.py /path/to/unpacked.bin
```

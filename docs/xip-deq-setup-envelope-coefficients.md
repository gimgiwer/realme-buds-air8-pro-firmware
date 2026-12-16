# Dynamic-EQ setup: header scales and frame smoothing coefficients

[Русская версия](xip-deq-setup-envelope-coefficients.ru.md)

Stock 1.1.0.90 initializes two header-derived scales and a pair of frame smoothing coefficients per band. These values feed different paths: the scales act on the [analysis level and output input](upper-ram-deq-band-analysis.md), while a frame coefficient multiplies the old value in the [gain update](xip-dynamic-eq-gain-update.md). The formulas are local binary32 setup, not measurements of audible gain or timing.

See also: [Dynamic EQ from a synthetic input to the filtered samples](deq-synthetic-numeric-chain.md).

See also: [Playback dynamic EQ: buffer sizes and lifetime](xip-playback-deq-workspaces.md).

## Header scales are not the two smoothing coefficients

The initializer at `0x0c0de378` takes header floats `H+8` and `H+0xc`, separately multiplies each by `f(0x3d4ccccd)`, then calls veneer `0x0c1b5f50` at `0x0c0de39e` and `0x0c0de3ae`. The upper-RAM helper `0x0035edf8` first multiplies each input by `f(0x40549a78)`; it then uses the rational/bit-pattern exponential proxy below, with the same five rational constants and lower clamp as this setup's band path. No call to the ordinary natural exponential is made for these two header scales.

It writes the raw results to `C+0x2c` and `C+0x30` respectively. The former feeds analysis-level combining at `0x0c0deb02`; the latter multiplies the separate float scratch input to output filtering at `0x0c0de9f6`. The [existing preset](xip-audio-tail.md#three-band-software-dynamic-eq) stores `0x4079999a` and `0x00000000` at `0x23b278..0x23b280`. Those two inputs give header result words `0x3fc88a80` and `0x3f800000`. That does not establish a blanket gain on the playback path.

## Per-band sample factor, frame proxy and in-place stores

For each of the already documented band records, the two suffix floats A and B (`20.0` and `200.0` in the checked three rows) feed the two calls at `0x0c0de3ee` and `0x0c0de402`. The positive context rate `Fs` comes from `C+4`, and the positive frame sample count `N` comes from `C+8`. For each factor `T`, the initializer first computes `E = exp32(RN32(f(0xc5095333)/RN32(Fs*T)))` using the [normal natural exponential path](ram2-pcm-log-exp.md) through `0x0c1b5880`. It stores the two sample factors to `C+0x80+4i` and `C+0x98+4i`. We do not infer physical units of `T` or the time between calls from these operations.

The loop at `0x0c0de45c..0x0c0de556` rereads both positive binary32 sample factors, computes the following frame proxy, and overwrites their slots. `f(w)` means reinterpret the bits `w` as binary32; `bits(E)` means the unsigned bit pattern; `RN32` rounds one operation; `FMA` rounds the product plus addend once. The conversion of `w` to binary32 before the first FMA in `frame_argument` is an integer-to-float conversion, unlike the bit reinterpretations around the mantissa and return value.

```text
exp2_proxy(x):
    u = max(x,-126.0)
    t = RN32(RN32(u-RN32(trunc_i32(u))) + (1.0 if x < 0.0 else 0.0))
    p = RN32(RN32(f(0x41ddd2fe)/RN32(f(0x409af5f8)-t)) + RN32(u+f(0x42f28c51)))
    return f(trunc_u32(RN32(FMA(-t,f(0x3fbebc8d),p)*8388608.0)))

frame_argument(E,N):
    w = bits(E)
    m = f((w & 0x007fffff) | 0x3f000000)
    d = RN32(f(0x3fdce9a3)/RN32(m+f(0x3eb444f9)))
    a = FMA(RN32(w),f(0x34000000),f(0xc2f87377))
    L = RN32(FMA(-m,f(0x3fbfbf75),a)-d)
    return RN32(L*RN32(N))

k = exp2_proxy(frame_argument(E,N))
```

This path is not a direct `exp32(N*input)` or a standard-library power. The gain update reads the A-side `C+0x80+4i` only when `old > target`, and the B-side `C+0x98+4i` otherwise (`0x0c0de300..0x0c0de322`). Both are factors on old value; the target gets the complementary factor. No per-sample or per-frame wall time is assumed.

## Host examples with the stored A/B pair

With synthetic `Fs=48000`, the checked natural exponential outputs are `0x3f7f6a2d` for 20 and `0x3f7ff101` for 200, independent of the later choice of `N`. The bit words below come from the complete setup equations with exact fused operations. For example, a single host exponential of the `N=240`, A-side argument product gives `0x3f13cd76` instead of `0x3f139c80`; the difference is not a different smoothing branch in the worker.

| Synthetic frame count `N` | A-side `k` | B-side `k` |
| ---: | --- | --- |
| 120 | `0x3f426580` | `0x3f78ff00` |
| 240 | `0x3f139c80` | `0x3f722f80` |
| 480 | `0x3eaa3e00` | `0x3f651e80` |

## Checked file span

Only `[0x0c65dc,0x0c660c)` is newly classified: 48 bytes for twelve directly read frame proxy words. The upper-RAM header-scale constants and both veneers were already documented. No code roots or firmware bytes change.

```sh
python3 analysis/verify_xip_deq_setup_envelope_coefficients.py /path/to/unpacked.bin
```

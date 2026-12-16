# Playback dynamic EQ: level estimate and two gain updates

English | [Русский](xip-dynamic-eq-gain-update.ru.md) · [Three-band preset](xip-audio-tail.md#three-band-software-dynamic-eq) · [Local logarithm and exponential](ram2-pcm-log-exp.md)

This is the software dynamic EQ in stock **1.1.0.90**, not the call EQ, ANC coefficient installer or hardware playback EQ. The ordinary active 24-bit path has separate histories for average amplitude, smoothed gain, and the gain value supplied to the coefficient builder. The static calculations do not establish that the effect was enabled in a particular playback session.

See also: [Dynamic EQ blend and release](ram2-playback-dynamic-eq-blend.md).

## Measuring a block

The worker at `0x0c0de814` is reached from the RAM2 call `0x002c4454` through veneer `0x002c4850`; file `0x0162e4` holds its odd Thumb pointer `0x0c0de815`. This branch requires the frame-dimension check, width field **24**, and nonzero enable at state +`0x2a0` (`0x0c0de81c..0x0c0de844`). It converts each signed PCM word to binary32 and scales by **2⁻²³** before the filter (`0x0c0de89a..0x0c0de8c6`). The mean uses a precomputed reciprocal of the per-channel count and a fused multiply-add of each filtered word's absolute value (`0x0c0de8d2..0x0c0de8f8`).

The next stage takes the first two scratch rows and multiplies their sum by the factor at state +`0x2c` divided by the channel count (`0x0c0deb02..0x0c0deb2e`). For mono the untouched second row is zero from initialization of this scratch. The factor at +`0x2c` comes from the preset header value scaled by 0.05 and passed to the established [approximate power-of-ten helper](main-call-gain-processing.md#from-the-preset-to-the-stored-scalar), not from applying a fixed 3.9 dB gain at the output (`0x0c0de392..0x0c0de3a2`).

## Level and target for one band

Use C for the state base and i for the band index. The helper called at `0x0c0deb44` keeps amplitude history at **C+`0xb0`+4i** and produces a new amplitude A by weighting the new measurement **M** by the coefficient **a** at C+`0x7c` (initialized to **0.9**) and the old amplitude by 1−a. The estimate operates on the bits of A, not on its integer truncation. For the finite ordinary values inspected here the instructions implement the following; f reinterprets an exact binary32 constant and f32 rounds a numerical value:

```c
A = fmaf(f32(1.0f - a), A_old, f32(a * M));
u = bits_u32(A);
m = interpret_f32((u & 0x007fffffu) | 0x3f000000u);
h = fmaf(f32(u), f(0x34000000), f(0xc2f87377));
h = fmaf(-m, f(0x3fbfbf75), h);
d = f32(f32(h - f32(f(0x3fdce9a3) / f32(m + f(0x3eb444f9)))) * f(0x40c0a8c2));
```

This bit-based rational level approximation is at `0x0c0de278..0x0c0de2ec`. It is not a call to a general logarithm or a measured acoustic level. The threshold **H** is C+`0x14`+4i and the requested gain **B** is C+`0xe4`+16i. For finite d and the nonzero stored threshold, if **B≥0**, desired gain is B for **d≤H**, otherwise **max(0,f32(f32(B/H)×d))**. If **B<0**, desired gain is zero for **d≤H**, otherwise **max(B,fmaf(f32(−B/H),d,B))** (`0x0c0de2dc..0x0c0de2fe/0x0c0de32c..0x0c0de35a`). The equality cases use different outputs for the two gain signs. The stock three bands store positive gain input 10 and threshold −50.

## Gain history versus coefficient-builder input

Let T be the desired gain. The old gain is at **C+`0xc8`+4i**. The update uses `fmaf(old_gain,k,f32(f32(1−k)×T))`. It reads k from C+`0x80`+4i only when **old_gain>T** and otherwise from C+`0x98`+4i (`0x0c0de300..0x0c0de326`). Setup first writes the sample factors from `expf(f32(K/f32(Fs * input)))`, with the stored binary32 constant K near −2197.2, and the two band inputs from the preset, **20 and 200** for every band (`0x0c0de3c8..0x0c0de406`). The [frame-length calculation](xip-deq-setup-envelope-coefficients.md) then overwrites both slots with the coefficients the update actually reads. Here Fs is the constructor's rate argument. The expf label refers to the verified software wrapper, not inferred time units for those preset inputs.

The caller then forms a **different** value: `fmaf(previous_output,f(0x3e4ccccd),f32(f32(new_gain*f(0x3da3d70b))*scale))` with an additional stored factor at **C+`0x284`+4i**. It writes that value both at C+`0x26c`+4i for the next update and **C+`0x254`+4i** for the coefficient builder (`0x0c0deb48..0x0c0deb60`). The builder reads the latter at `0x0c0de956` and is called at `0x0c0de95c`, together with the stored frequency and Q. Thus the gain EMA value is not passed directly to the builder and neither EMA is a direct PCM multiplier.

For a host-only example with A_old=1/256, M=1/64, B=10 and H=−50, the estimated level is about **−36.802** and T about **7.3603**. Using synthetic k values 0.875/0.5, previous output 0.25 and scale 1.5, an old gain of 9 gives gain word **`0x410cb87c`** and builder input **`0x3f8d7de8`**. Starting from old gain 5 gives **`0x40c5c3e0`** and **`0x3f4aa790`** instead. Those k values illustrate the two branches; they are not assigned to a stock rate.

## Checked file spans

These 56 bytes are directly read literals. The band preset and RAM2 veneer word were already identified separately.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0c635c, 0x0c6378)` | Level approximation and zero target clamp. |
| `[0x0c65d0, 0x0c65dc)` | Amplitude history weight, header scale and smoothing exponent numerator. |
| `[0x0c6b74, 0x0c6b78)` | 24-bit word normalization factor. |
| `[0x0c6b84, 0x0c6b90)` | Absolute-mean initial zero and two distinct post-update weights. |

Run `python3 -B analysis/verify_xip_dynamic_eq_gain_update.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_dynamic_eq_gain_update.py) pins the stock image and operand flow and tests the finite examples without running firmware.

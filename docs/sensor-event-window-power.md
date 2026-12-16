# Sensor event window RMS and packed powers

[Русская версия](sensor-event-window-power.ru.md)

Static trace of the stock 1.1.0.90 sensor event path. This follows the stored window into the environment detector's denominator and separates that normalization from the packed-power calculation. Numerical results below are host calculations, not measured acoustics or firmware execution.

See also: [Sensor window energy by hop phase](sensor-window-overlap-energy.md).

## Window coefficients and RMS

The constructor puts 120 at event object `E+0x18` and 256 at `E+0x40` (`0x004c8810`, `0x004c881e..0x004c882c`). The call at `0x004c8916` passes those values to `0x004d1d2c`. The branch at `0x004d1d80..0x004d1d8a` takes the (256,120) case, returning the [129 stored signed Q15 values](sensor5-data.md) at `0x202e1044` (file `0x1fb270`) and writing a shift of zero at `0x004d1e1a`.

At `0x004c891e..0x004c8940`, the constructor computes `1/sqrt(1 << shift)`, which is exactly 1 here, and loads the binary32 factor 2⁻¹⁵. The loop bound at `0x004c8968..0x004c8972` sends indices 0–128 through the signed-halfword conversion and two multiplies at `0x004c8974..0x004c8986`. The remaining indices 129–255 use the already written value `W[256-i]` via `0x004c8948..0x004c8956`. Thus the center and index zero are each written once, not repeated at an extra endpoint.

The call at `0x004c8996` passes `*(E+0x50)` (the same window pointer in both argument registers), length 256 and the address of `E+0x54` to `0x00542180`. In the helper the already mapped positive-zero literal at file `0x1cb0b4` initializes the accumulator. The multiply at `0x005421a4` starts with the **second** pair. The fused operations at `0x005421b0`, `0x005421bc` and `0x005421c0` add the first, third and fourth products in that order. The separate addition at `0x005421c6` updates the running sum. There are exactly 64 complete groups, so this call skips the remainder loop. The helper stores the dot product at `0x0054220e`; the constructor divides by 256, takes the square root and overwrites `E+0x54` at `0x004c89aa..0x004c89c6`.

In this equivalent sketch, `R` rounds to binary32 with nearest-even for the numerical fixture, and `fma` rounds the product-plus-add once. The stored Q15 values and powers of two in the first line are exactly representable.

```c
W[i] = Q15[min(i, 256-i)] * 0x1p-15f;  // 0 <= i < 256; shift = 0
s = 0.0f;
for (i = 0; i < 256; i += 4) {
    t = R(W[i+1] * W[i+1]);
    t = fma(W[i],   W[i],   t);
    t = fma(W[i+2], W[i+2], t);
    t = fma(W[i+3], W[i+3], t);
    s = R(s + t);
}
rms = R(sqrt(R(s / 256)));
```

For the pinned half-window, the replay gives sum of squares **119.9989242554** (`0x42efff73`), mean square **0.4687457979** (`0x3eefff73`) and RMS **0.6846501231** (`0x3f2f453b`). The arithmetic mean of the same window, rounded once for comparison only, is **0.5797415972** (`0x3f1469f2`); the constructor does not use this mean.

## Environment denominator

The load at `0x004c8a06` puts this RMS in `s0` before the environment constructor call at `0x004c8a10`. The callee preserves it at `0x004c8470` and stores it in the new object at `Env+0x1c` at `0x004c8492`. The returned pointer goes to `E+0xd4` at `0x004c8a16` and is reloaded at `0x004c9240` for the worker call at `0x004c924e`.

The constructor also receives `N` from `E+0x40` at `0x004c8a04`, preserves it at `0x004c846a` and stores it in `Env+0x18` as part of the paired write at `0x004c8496`. The worker loads this field at `0x004c84ce`. The [environment score](sensor-event-state-labels.md) takes the square root of the scaled powers of bins 1–31. At `0x004c859e..0x004c85b0`, it forms `(N/2) * Env.rms` and divides by it before calling the log-like helper at `0x004c85b4`. For this window, the denominator is **87.6352157593** (`0x42af453b`). The scale is therefore a window-RMS correction, not the arithmetic mean of the taper, an independent gain control or a sound-pressure calibration.

## Packed powers

The [overlapping frame path](sensor-frame-processing.md) supplies scale 1 in `s0` for its three calls to `0x00542218`; their results feed the power routine `0x0054f26c` at `0x004c8d38`, `0x004c8db8` and `0x004c8e38`. Each call passes `N/2 = 128`. This routine consumes the 256-word packed spectrum, not the window array.

For DC, `0x0054f26e..0x0054f278` squares word 0. For the interior, the `(128-1)&~3` and `(128-1)&3` bounds at `0x0054f27e..0x0054f298` give 31 groups of four pairs, then three pairs at `0x0054f320..0x0054f378`. Each pair is two separately rounded squares and a separately rounded add, as at `0x0054f2b0..0x0054f2ba`, not an FMA. Finally `0x0054f37c..0x0054f38c` squares word 255 and writes Nyquist at output index 128.

```c
P[0] = R(X[0] * X[0]);
for (k = 1; k < 128; ++k)
    P[k] = R(R(X[2*k-1] * X[2*k-1]) + R(X[2*k] * X[2*k]));
P[128] = R(X[255] * X[255]);
```

For a synthetic interior pair with binary32 words `0x3c010204` and `0x3d418306`, the above instructions round to `0x3b165702`. Replacing the sum of the two rounded squares by an FMA with one rounded square gives `0x3b165703` with either product fused. The example uses ordinary finite values; it does not assert a physical channel or device output.

## Checked file spans

| Unpacked range | Bytes | Direct evidence |
|---|---:|---|
| `[0x1f03c0,0x1f03c4)` | 4 | `0x38000000`, PC-relative load at `0x004c8940` |

This is 4 newly typed bytes. The local terminal call at `0x004c8b64` leads through `0x0054280c` and the call at `0x00542812` to already confirmed terminal path `0x00543298`. Removing the two fallthroughs excludes 80 incidental Thumb-candidate bytes at `[0x1f0374,0x1f03c4)` and 10 at `[0x1cb6b6,0x1cb6c0)`; only the referenced scale word is positively typed here. The previously mapped window and positive-zero literal are not counted again.

Run [the offline verifier](../analysis/verify_sensor_event_window_power.py) against the pinned unpacked image. It checks the selector, literal loads, dot and power arithmetic, argument handoff and synthetic numerical fixtures. It does not execute target instructions.

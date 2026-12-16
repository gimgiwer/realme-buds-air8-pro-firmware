# Sensor AEC: optional adaptive gains

English | [Русский](sensor-aec-optional-gain.ru.md) · [Shared AEC core](sensor-aec.md) · [Byte evidence](byte-evidence.md)

Static analysis of **1.1.0.90**. The optional update calculates internal gains for spectral adaptation. It does not scale the returned PCM, and it is **off in the three inspected constructor calls**. The calculations below describe compiled code, not an observed acoustic response.

See also: [Recovering filter taps from the sensor echo canceller](sensor-aec-tap-extraction.md).

## Where the optional path sits

The captures and two transfer-function trainers analyzed in the [core report](sensor-aec.md#callers-and-state-allocation) pass a zero option record: `0x0054a8f2..0x0054a906` for capture; `0x004c1688/0x004c16f6..0x004c1720` for the two trainers. The constructor copies option byte 1 to `A+5` at `0x0054ba86/0x0054ba88`. Zero skips the optional buffer constructor at `0x0054bb2a` and the optional post-update block at `0x0054e01e → 0x0054e5b8`. This is independent of option byte `A+4`.

When `A+5` is nonzero, the early block at `0x0054d80c..0x0054d966` applies the stored `A+0x48` gains to the previous residual spectrum instead of recalculating the zero-option normalization. Later, the inverse transform has produced the prediction, and at `0x0054dcfa` the overlap prefix is cleared. The optional transform at `0x0054dd12` saves this prediction's spectrum to `A+0x8c` **before** subtraction. The current unrounded residual is transformed into `A+0x38` at `0x0054df20`; only then is the returned residual rounded. Both optional gain writers run after the residual output and write back to the same `A+0x48` for the next update, not to the PCM buffer.

## Powers and retained state

Let `F` be the frame length from `A+0x10`, `N` the even transform length from `A+0x18`, and `X`, `Y`, `U` the sums of squared **new reference**, predicted, and unrounded residual samples, respectively. `0x0054d446..0x0054d510` accumulates `X` while appending the new reference; the residual loop at `0x0054dd78..0x0054df14` accumulates `Y`, `U`, and the separate `C = sum((desired − residual) × residual)`. The first subtraction in `C` is actually executed again, rather than reusing the original prediction word. The residual energy floor is `E = maxnum(U, float(100 × F))` (`0x0054e036/0x0054e13c/0x0054e45c`), not a limit on PCM samples.

`0x0054e022..0x0054e282` writes current residual power `e_power` at `A+0x7c` and prediction power `y_power` at `A+0x78`: each real endpoint is squared, and each complex bin uses two separately rounded squares and an addition. Across all `N/2+1` bins, it first saves deviations `de = e_power − old_e`, `dy = y_power − old_y` in the buffers at `A+0x90/+0x94` (`0x0054e29c..0x0054e2e6`), then separately advances histories `old += (F / sample_rate) × deviation` at `0x0054e46c..0x0054e4c2` (`A+0x80` residual, `A+0x84` prediction). The dot products use the saved deviations from **before** that update (`0x0054e330..0x0054e45a`). The constructor forms `F / sample_rate` and `(0.5 × F) / sample_rate` separately at `0x0054bc1c..0x0054bc56`.

From `0x0054e4c4`, `z = ((0.5 × F) / sample_rate) × Y / E` advances the cross and prediction-auto scalars at `A+0x58/+0x5c`. Auto is floored at 1; the cross term is clamped between `0.005 × auto` and `auto`. The clamped cross divided by auto supplies the ratio at `0x0054e534`. The literal selector at `0x0054e540..0x0054e54c` substitutes **32767** only when the ratio is strictly above **16383**; it is not a clamp to 16383. The traced finite clamped ratio does not approach this threshold.

## Gain selection and writes

For finite inputs the following is C-like pseudocode. Each floating operation rounds to binary32; `dot` uses separately rounded products and forward additions. `ref_power` is the separately tracked reference power at `A+0x44`. The pseudocode combines the conditional stores of the clamped cross and the separate grouped and tail bin loops without claiming a particular mode is active.

```c
E = maxnum(sum_e2, float(100 * F));
z = ((0.5f * F) / sample_rate) * sum_y2 / E;
auto_next = maxnum(1.0f, (1.0f - z) * auto_old + z * dot(dy, dy));
cross_next = minnum(auto_next,
                    maxnum(0.005f * auto_next,
                           (1.0f - z) * cross_old + z * dot(de, dy)));
ratio = cross_next / auto_next;
k = ratio > 16383.0f ? 32767.0f : ratio;
if (!latched && accum > float(partitions) && k * sum_y2 > 0.03f * sum_y2)
    latched = 1;
if (latched) {
    latched = 1;
    g1 = (3.0f * (k * sum_y2) + 1e-4f * sum_x2) / E;
    g2 = cross_time * cross_time / (E * sum_y2 + 1.0f);
    g = 0.3f * minnum(0.5f, maxnum(g1, g2));
    for (i = 0; i <= N / 2; ++i) {
        num = 0.7f * minnum(k * y_power[i], 0.5f * e_power[i]) + g * e_power[i];
        den = (ref_power[i] + float(N * N * N)) * e_power[i] + 1e-7f;
        gain[i] = num / den;
    }
} else {
    a = sum_x2 > float(1000 * N) ? minnum(0.5f * sum_x2, 0.5f * E) / E : 0.0f;
    for (i = 0; i <= N / 2; ++i)
        gain[i] = a / (ref_power[i] + float(N * N * N));
    accum += a;
}
```

The constructor clears latch `A+0x50` and accumulator `A+0x54`. If not already latched, **both** strict tests at `0x0054e5d4..0x0054e5f6` must succeed; equality at either goes to the fallback. The count used in the first test is the **partition count**, not elapsed frames. The fallback's threshold equality also takes the zero numerator path (`0x0054e87c..0x0054e89c`). Only the fallback increments the accumulator (`0x0054e9be..0x0054e9c6`); the active gain uses the block scalar and two distinct bin powers (`0x0054e55e..0x0054e662`, tail store at `0x0054e85c`). With 512 transform words there are 257 gains; neither writer converts them to PCM width.

For a host-only synthetic example with `N=512`, `F=240`, `X=1024000`, `Y=20000`, `E=30000`, `C=10000`, `k=0.05f` and `ref_power=10`, the unlatched fallback gives gain bits `0x317ffffe`. In the active state, `y_power=8` or `80` with `e_power=4` yields `0x3075c28e` or `0x314ccccb`, respectively, selecting different sides of the numerator's minimum. The examples reproduce arithmetic, not a particular headset setting.

## Half-open byte evidence

| Unpacked range | Confirmed data | Direct readers |
| --- | --- | --- |
| `[0x1d616c, 0x1d6170)` | Zero for reference sample energy | `0x0054d446` |
| `[0x1d6ddc, 0x1d6de0)` | Zero for prediction/residual/cross sample sums | `0x0054dd24` |
| `[0x1d7464, 0x1d7468)` | Zero for deviation dot products | `0x0054e320/0x0054e3e0` |
| `[0x1d7764, 0x1d7778)` | 16383, 32767, 1e-4, 0.3, 0.03 | `0x0054e538/0x0054e544/0x0054e55e/0x0054e598/0x0054e5e0` |
| `[0x1d7878, 0x1d7884)` | Zero fallback numerator, 0.7, 1e-7 | `0x0054e89c/0x0054e604/0x0054e608` |

```sh
python3 analysis/verify_sensor_aec_optional_gain.py unpacked.bin
```

The [checker](../analysis/verify_sensor_aec_optional_gain.py) verifies the pinned image, option gates, arithmetic instructions, literal reads and synthetic arithmetic. No firmware or device is executed.

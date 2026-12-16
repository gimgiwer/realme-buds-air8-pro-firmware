# XIP: spatial PCM blend control and high-rate expansion

English | [Русский](xip-spatial-transition-control.ru.md) · [A2DP spatial PCM path](spatial-audio.md) · [Separate lane-mix tables](xip-spatial-lane-transition.md)

The local spatial PCM worker has a scalar blend after filtering. Its stored blend weight at +0xe0 is not the index at +0x214 used by the earlier four-table lane mixer. The initializer clears the table index, but no writer that advances it was established here. The control below does not step that index.

## Control and blend arithmetic

With positive requested count N, the initializer sets weight to zero, target to one and step to 0.1f/N. It stores a separate working count at +0x64: N at rates up to 48,000 and integer N/2 at higher rates. The request entry at `0x0c0df638` returns immediately when the requested value equals the active word at +0xa0. It compares with active, not with the current target. If they differ, request 1 sets target to 1; the other branch sets target to 0 and arms the separate pending-off path. The earlier overview documents the pending counters.

For finite targets, the weight rises only when the target is **above** 0.9f and falls only when it is **below** 0.1f. Both thresholds are exclusive; a target within the closed interval leaves the weight unchanged. A rising or falling step clamps at the target, and the updated weight is used for the current sample. The second lane, when enabled by context +0x70, uses the same weight without stepping it again. The low-rate loop processes the working count; the high-rate loop processes twice that count. These are counts of sample positions in the local loops, not an observed duration.

There are two distinct blends. The first prepares the filtered array with coefficients p, q and g from +0x48, +0x4c and +0x50. The ramp then blends this value with the original dry array. The arrays at +0x78/+0x7c hold dry samples and the arrays at +0x80/+0x84 hold filtered, then prepared, then blended values. The code below models the finite arithmetic for either rate path.

```c
// w = context +0xe0; target = +0xe4; step = +0xe8.
float prepare(float dry, float filtered, float p, float q, float g) {
    return g * fmaf(filtered, q, dry * p);
}

if (target > 0.9f)
    w = min(w + step, target);
else if (target < 0.1f)
    w = max(w - step, target);
out0 = fmaf(prepared0, w, dry0 * (1.0f - w));
if (second_lane)
    out1 = fmaf(prepared1, w, dry1 * (1.0f - w));

// Once the block reaches the output tail:
if (w < step)
    active = 0;
```

The final comparison clears active only when the weight is **strictly below** the step; equality does not clear it. Output writes on this path convert the blended float to an integer toward zero and saturate to signed 24 bits. They are separate from the earlier table mix. As a synthetic example, dry=16, filtered=48, p=0.25, q=0.5 and g=0.5 give a prepared value of 14. With an updated weight of 0.5, the final float result is 15. This is not a measured gain.

## High-rate expansion before the blend

Above 48,000, the calls at `0x0c0e003e` and, when the second lane is enabled, `0x0c0e0398` pass the filtered arrays and working count to `0x0c0def28`. The two lanes use separate history pointers from +0xcc and +0xd0. The helper first copies backward in place, writing every input word twice. It then applies this recurrence over the doubled float array, with the first product separate and the subsequent sums fused. It saves the final four history words in order `x1, x2, y1, y2`.

```c
// History holds the last two inputs and outputs, newest first.
for (int j = m - 1; j >= 0; --j)
    buffer[2*j] = buffer[2*j + 1] = buffer[j];

for (int j = 0; j < 2*m; ++j) {
    float x = buffer[j];
    float y = -(a * y2);
    y = fmaf(b, x2, y);
    y = fmaf(c, x1, y);
    y = fmaf(-d, y1, y);
    y = fmaf(b, x, y);
    buffer[j] = y;
    x2 = x1; x1 = x;
    y2 = y1; y1 = y;
}
```

Here a, b, c and d are about 0.171573, 0.292893, 0.585786 and −2.22×10⁻¹⁶. The last coefficient is not exactly zero. A synthetic unit input at working count 1 with all four history words zero produces two filtered words `0x3e95f61a` and `0x3f60f127`, about 0.293 and 0.879. The raw duplicated input is [1,1]; the output is not simply two identical copies.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0c0df284..0x0c0df2b0`, `0x0c0df328..0x0c0df348` | Working count, unhalved N in the step denominator, initial target and weight. |
| `0x0c0df63a..0x0c0df658`, `0x0c0df672..0x0c0df67e` | Comparison against active, then target choice for a new request. |
| `0x0c0dfe5c..0x0c0dfea2`, `0x0c0e0052..0x0c0e0080` | Rate split and first blend of dry and filtered samples. |
| `0x0c0dfef8..0x0c0dff76`, `0x0c0e000e..0x0c0e0032`, `0x0c0e00d8..0x0c0e01a4` | Target tests, clamp, shared weight and rate-dependent loop limits. |
| `0x0c0dff78..0x0c0dffb6` | Strict active clear and storage of the saturated first lane. |
| `0x0c0def28..0x0c0defba` | Backward duplication, fused float recurrence, and persisted history. |

## Float literals

The ranges `[0x0c6fd4, 0x0c6fe4)` and `[0x0c7d80, 0x0c7d88)` contain the expansion filter literals and the two ramp thresholds. The additional pool at `[0x0c74a4, 0x0c74b0)` holds the step numerator loaded from `0x0c0df4a4` and two previously referenced diagnostic pointers. The call at `0x0c0df49e` reaches the [non-returning diagnostic](cp0-tail.md) through `0x0c1b60c0`. The walker no longer follows it into the padding or the pool. The three ranges account for 36 data bytes in total, without counting the [name](xip-label-earlier.md) or [message](xip-timer-audio-labels.md) a second time. Verify with `python3 -B analysis/verify_xip_spatial_transition_control.py unpacked.bin` (Capstone 5). This reads the pinned image and checks synthetic arithmetic without running the firmware.

# Sensor rate expansion: repeat groups, then filter forward

[Русская версия](sensor-rate-expansion.ru.md)

The Sensor Hub callback `0x004d1eac` in stock 1.1.0.90 copies each whole interleaved sample group several times, working from the last input group back to the first. Its filter then reads the expanded data in the usual forward sample order. This is separate code from the [Main RAM2 expansion callback](ram2-rate-expansion.md), and its ordering differs from the sensor's [mode-4 reduction path](sensor-decimator-math.md).

See also: [Sensor resampler frequency response](sensor-resampler-response.md).

## Constructor and callback arguments

The [eight-mode constructor](sensor0-numeric-math.md) sets up expansion for modes 0–3. Each branch builds the same odd pointer `0x004d1ead` from two immediate halves, then writes factor and state at `0x0055771a` and the callback at `0x00557720`.

| Constructor mode | Factor F | Frame length passed to its filter constructor | Callback pointer formation |
|---:|---:|---:|---|
| 0 | 2 | 2 × N | `0x0055760c/0x00557612` |
| 1 | 3 | 3 × N | `0x005576a2/0x005576a8` |
| 2 | 4 | 4 × N | `0x00557630/0x00557636` |
| 3 | 6 | 6 × N | `0x00557658/0x0055765e` |

The adapter `0x004d2b44` preserves the input pointer in `r1`, destination in `r2` and input element count `N` in `r3`. It loads the filter context and factor from object offsets `+0x14` and `+0x10`; the incoming stack fields are width, lane count **C** and factor **F**, in that order. The callback pointer is loaded from `+0x18` at `0x004d2b50` and invoked at `0x004d2b5a`. Here `N` counts scalar elements, not bytes and not interleaved groups.

## Expansion before filtering

For nominal positive counts with complete groups, the outer index starts at `N−C` and decreases by C. The first destination for each group is `k*F`; every repeated group advances the destination by C and reads the same complete source group. In the 32-selector branch, `0x004d218c` obtains the last source index, `0x004d21ba/0x004d21cc` form the destination index and stride, and `0x004d2212/0x004d2218` move both backward to the preceding group. It forms an even repetition bound at `0x004d21aa`, advances by two copies at `0x004d227a`, and handles a final odd repetition at `0x004d2250..0x004d2266`. There is no zero insertion or alternation of individual lanes.

```c
for (int k = N - C; k >= 0; k -= C)
    for (int j = 0; j < F; ++j)
        for (int i = 0; i < C; ++i)
            dst[k*F + j*C + i] = src[k+i];

return filter_for_width(state, dst, N*F);
```

With a common input/output base and sufficient room, processing later source groups first accommodates ordinary in-place expansion. Within each group, the logical lane order is preserved. For `N=4, C=2, F=3`, the two pairs (10, −20) and (30, −40) yield three successive copies of the first pair and three of the second, for 12 scalar elements **before** filtering.

| Width selector | Type passed through the copy | Tail call for the expanded destination |
|---:|---|---|
| 16 | Halfwords at `0x004d1ff6/0x004d1ffe`; the copy reads F as a signed halfword at `0x004d1eea`, equivalent for the stored factors. | Count multiply `0x004d26e4`, `0x004d26f2 → 0x0054ad34`. |
| 24 | Full 32-bit words at `0x004d24f6/0x004d24fc`, not packed three-byte samples. | Count multiply `0x004d27e8`, `0x004d27f4 → 0x0054af34`. |
| 32 | Full 32-bit words at `0x004d2298/0x004d229e` with no change to the bit patterns during copying. | Count multiply `0x004d279e`, `0x004d27aa → 0x0054b0ec`. |

The tail counts use the full factor word. Use of these width selectors does not establish an audio link format. The [filter wrappers](sensor-decimator-math.md) explain the separate conversion and rounding for the signed 16- and 24-bit paths.

## Forward order and persistent state

The binary32 wrapper first applies its separate saved gain; a representative load, multiply and store appear at `0x0054b12c..0x0054b140`. Then `0x0054b1b6..0x0054b1e6` iterates the C logical lanes, advancing the sample base by one 32-bit word and the lane context by 12 bytes. It passes `(N*F)/C` samples per lane and C as the stride to `0x00541404`; `0x005415b0` turns C into the byte stride on the multi-lane path. The loads at `0x005415fe/0x0054161a` and the feedback operation at `0x00541626` consume successive positions in that lane, with the first output contributing to the second. The stores at `0x005416f6..0x00541704` retain the last two input and output values of each section for the next call. The backwards expansion does not reverse this filter history.

To illustrate the order only, replace the stored sections with a synthetic one-step sum `y=x+previous_x`, starting from independent previous inputs (1, −2). The same expanded block gives lane 0: 11, 20, 20, 40, 60, 60; lane 1: −22, −40, −40, −60, −80, −80. The final previous inputs are (30, −40). This is not a calculated or measured response of any stored preset. The stored presets are the previously documented 4/5/5/5 active sections for factors 2/3/4/6; count-bounded reads do not give the adjacent zero-filled slots a positive runtime use. The [traced stock event constructor](sensor-wind-event.md) selects mode 4 reduction, not this expansion path.

## Checked file spans

| Unpacked range | Bytes | Direct consumer |
|---|---:|---|
| `[0x1f96a4,0x1f96b6)` | 18 | Neighboring `get_conj_win_half` label including NUL, formed by the address instruction at `0x004d1e48` and passed at `0x004d1e4c`. |

The label belongs to the preceding [window selector](sensor-event-window-power.md), not the rate expansion algorithm. Its final terminal call at `0x004d1e92` reaches the already verified `0x00543298` path. Without that false fallthrough, 22 incidental candidate bytes at `[0x1f96a2,0x1f96b8)` are removed. A new explicit root from the constructor's callback pointer preserves the actual expansion code, adding no previously unclassified code bytes. Only the precisely referenced 18-byte name is newly typed; alignment and the unused preset slots remain unclassified.

Run the [offline verifier](../analysis/verify_sensor_rate_expansion.py) for the pinned unpacked image. It checks the constructor pointers, group and filter handoffs, the exact neighboring label and synthetic examples without executing target code.

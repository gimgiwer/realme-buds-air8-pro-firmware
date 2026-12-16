# Local battery-level timing history

English | [Русский](battery-level-state.ru.md) · [Battery reporting](battery-reporting.md) · [History initializers](init-ui-audio-defaults.md)

The local gauge worker reaches `0x0c08909c` from `0x0c076608`, `0x0c0767b0` and `0x0c0767c0`. The history worker uses the mapped local gauge byte returned by `0x0c07b9a8`, not a raw reading, the minimum of two earbuds, or the phone's 0–9 bucket. It tracks time between **changes** in the mapped level rather than averaging voltage samples or measuring battery capacity.

See also: [Battery level: accumulator and integer steps](xip-battery-gauge-accumulator.md).

## Data

| Item | Location | Role |
| --- | --- | --- |
| Anchor, previous mapped level, previous time | `0x200c8314`, `0x200c8315`, `0x200c8318` | Initialized to 255, 255, and 255 respectively; only the level sentinel is tested here. |
| Timing bins | `0x200d2f64..0x200d2f96` | Exactly 25 u16 values; the last begins at `0x200d2f94`. A bin receives the low halfword of a subtraction of coarse timestamps. |
| Main worker literal pool | `0x0711c4..0x0711e0` | Six RAM location words and reciprocal `0x10624dd3`, all loaded by this worker. |
| Local time-split constants | `0x07108c..0x071098` | Three fixed-point division constants for the local seconds/minutes/hours/days conversion. |

The two half-open file annotations total **40 bytes**; the RAM locations above are not new file annotations. At `0x0c0890a8..0x0c0890c0` the code gets system ticks, applies the rounded ticks-to-milliseconds helper, then divides the resulting unsigned value by 1,000. These are coarse seconds on that software timebase, not timed measurements of a charge cycle.

## C-like reconstruction

The names are descriptive. `byte_fill` is the established [byte-fill shim](ram1-utilities.md) called through `0x0c1b5ce0`. `sum25` is a sum of all 25 unsigned halfwords, not an average. `history_side_helper` stands for the separately called `0x0c087e84`; its wider effects are outside this reconstruction.

```c
bool battery_history_update(void) {
    uint8_t level = mapped_local_gauge();
    uint32_t ms = rounded_ticks_to_ms(read_ticks());
    uint8_t prev = previous_level;

    if (level == prev)
        return false;
    uint32_t now = ms / 1000;

    if (prev == 255) {
        anchor_level = level;
        previous_level = level;
        previous_s = now;
        return true;
    }

    if (level > prev || level >= anchor_level) {
        byte_fill(bins, 0, 50);
        anchor_level = level;
        previous_level = level;
        previous_s = now;
        return true;
    }

    unsigned depth = anchor_level - level;
    unsigned step = prev - level;

    if (depth <= 25) {
        bins[depth - 1] = (uint16_t)(now - previous_s);
    } else if (step <= 24) {
        for (unsigned i = 0; i < 25 - step; ++i)
            bins[i] = bins[i + step];
        byte_fill(&bins[25 - step], 0, 2 * (step - 1));
        bins[24] = (uint16_t)(now - previous_s);
        if (sum25(bins) <= 1800)
            history_side_helper();
    } else {
        byte_fill(bins, 0, 50);
        anchor_level = level;
        history_side_helper();
    }

    previous_level = level;
    previous_s = now;
    uint8_t scratch[4] = {0, 0, 0, 0};
    add_seconds_to_fields(sum25(bins), scratch);
    return true;
}
```

## Branch witnesses and limits

- **No change, first observation, or rise.** `0x0c0890bc` returns 0 when the mapped byte is unchanged; neither the bins nor the timestamp is written. The first-observation branch at `0x0c089172` sets the anchor and previous fields without clearing history. A changed value at or above the anchor, or a rise over the previous value, clears all 50 bin bytes and reanchors via `0x0c089158`.
- **Small depth: one indexed write, no threshold check.** When both previous and anchor exceed the new value and depth is at most 25, `0x0c08918c..0x0c08919e` writes only bin `depth − 1`. Its branch at `0x0c0891a2` skips the comparison with 1,800. The interval belongs to one update, even if the mapped level dropped by more than one point.
- **Deep drop: shift or clear.** With depth above 25 and a step of 1–24, `0x0c0890ea..0x0c08911a` shifts the retained bins left by that step, zero-fills the intermediate tail, and writes the new interval only at slot 24. It does not change the anchor. Only this sliding branch compares its sum to 1,800 at `0x0c08912c`; the side helper is called on **≤1,800**, including equality. A step of 25 or more instead reaches `0x0c0891aa`, clears the bins, reanchors, and invokes the side helper without that comparison or a new interval write.
- **Local scratch, not a report field.** The three falling paths converge at `0x0c089132`, save the new previous level and time, and sum the bins (a second time on the sliding path). `0x0c08914c` gives the result to `0x0c088f5c` with a zeroed four-byte stack destination. On that call, the converter produces seconds modulo 60, minutes modulo 60, hours modulo 24, and whole days. The history worker does not read or publish these four bytes; it returns 1 for a change.

Reproduce with `python3 -B analysis/verify_battery_level_state.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_battery_level_state.py) verifies the image hash, chosen spans, branch evidence and division constants without executing firmware.

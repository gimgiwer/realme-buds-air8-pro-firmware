# NTC class transitions in the local charge policy

English | [Русский](peripheral-sampling-state.ru.md) · [NTC and case input](peripherals.md) · [Battery reporting](battery-reporting.md)

The local policy at `0x0c075f2c` consumes the **cached numeric NTC class**, not a raw ADC reading or temperature. In 1.1.0.90 it keeps a separate last-applied class and can react differently to a repeated class 3 than to other repeated classes. The reconstruction stops at two local downstream calls. It does not measure charging, set device state, identify a physical cutoff, or describe the case firmware.

See also: [Local battery level state](battery-level-state.md).

See also: [NTC histories: raw samples and temperature classification](xip-ntc-sample-window.md).

## Data and dispatch

- The image stores `[4, 1, 2]` at file `0x23e118..0x23e11b`: last class `0x200c8194`, enable byte `0x200c8195`, profile byte `0x200c8196`. These are initial bytes, not readbacks. The battery gauge chooses one increment table when the profile equals 1, and its other table otherwise, at `0x0c0766a8..0x0c0766b6`. Thus the stored 2 is not a third gauge table.
- `0x0c075f8a` writes a changed non-3 class before the bounds check; a value above 4 would still change the last-class byte but would not dispatch. The bounded `TBB` at `0x0c075f90` uses five offset bytes only, at file `0x05df94..0x05df99`. The two new map spans total **8 bytes**. Padding after the offsets is not part of the table.

| Class | Stored target | Observed branch behavior |
| --- | --- | --- |
| 0 | `0x0c075fc4` | On change, selects profile 1 and clears auxiliary byte `0x200ce5d1`. |
| 1 | `0x0c075f9a` | On change, selects profile 0 and clears the auxiliary byte. |
| 2 | `0x0c075fd2` | On change, selects profile 1 and auxiliary value 1. |
| 3 | `0x0c075fec` | Stored slot, but the explicit check routes class 3 to `0x0c075f60` before the table. The explicit route leaves the profile and auxiliary bytes alone. |
| 4 | `0x0c075f9a` | Same profile and auxiliary writes as class 1, on change. |

## C-like reconstruction

The names below are descriptive. `mode_byte()`, `gauge_byte()` and `ntc_class()` are the readers `0x0c07e89c`, `0x0c07e444` and `0x0c07de2c`. The gauge getter only reads RAM; the second call’s result is overwritten before use, so that call is omitted below. The two terminal calls `local_profile_path()` and `local_clear_path()` are `0x0c075d00` and `0x0c0a2f64`. Only the former immediately stores enable=1. The calls are not evidence of electrical current.

```c
void apply_ntc_class(void) {
    if (mode_byte() == 1) {
        if (setup_latch != 0 || gauge_byte() > 68)
            return;
        setup_latch = 1;
        last = 4;
        special_gauge = 0;
    }

    uint8_t c = ntc_class();
    if (c == 3) {
        if (enabled == 0) {
            if (last == 3)
                return;
            last = 3;
            enabled = 0;
        } else {
            enabled = 0;
            last = 3;
        }
        local_clear_path();
        return;
    }

    if (last == c)
        return;
    last = c;
    switch (c) {
    case 0:
        if (profile != 1) profile = 1;
        if (auxiliary != 0) auxiliary = 0;
        break;
    case 1:
    case 4:
        if (profile != 0) profile = 0;
        if (auxiliary != 0) auxiliary = 0;
        break;
    case 2:
        if (profile != 1) profile = 1;
        if (auxiliary != 1) auxiliary = 1;
        break;
    default:
        return;
    }
    local_profile_path();
}
```

## Guards that change the outcome

- **One-shot branch.** In mode 1, `0x0c075f36..0x0c075f56` returns before reading the NTC class when setup latch `0x200ce5bc` is nonzero or the stored gauge byte exceeds 68. Otherwise it sets that latch, substitutes last class 4, clears special-gauge flag `0x200ce5bd`, and continues. A separate path at `0x0c075ec4..0x0c075ee4` clears the latch on its gauge-above-68 branch. The threshold is in the stored gauge, not degrees or the final reporting scale.
- **Repeated class 3.** `0x0c075f60..0x0c075f76` returns unchanged only when enable is already zero and last class is already 3. The nonzero-enable path at `0x0c075fb6..0x0c075fc0` clears enable and still dispatches even if the cached class was 3. For non-3 classes the equality check at `0x0c075f84..0x0c075f88` does not test enable.
- **Separate quality flag.** In the periodic path, state 1 at `0x200f80b0` leads to a low-sample quality flag read at `0x0c076048`. A clear flag calls this policy at `0x0c07604e`; a set flag takes `0x0c07605e..0x0c07606c` instead, clearing enable, calling the same local clear helper, then setting last class to 4. It does **not** dispatch table row 4 in that call. Sampling and class application are still separate; no claim is made that the cached class came from that timer invocation.

Reproduce with `python3 -B analysis/verify_peripheral_sampling_state.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_peripheral_sampling_state.py) verifies the image hash, both spans and static branch witnesses without executing firmware.

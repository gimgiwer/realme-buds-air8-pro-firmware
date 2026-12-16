# ANC: five gain banks, a final multiplier and a 512-step ramp

English | [Русский](xip-anc-gain-banks.ru.md) · [Internal mode rows](xip-anc-mode-records.md) · [Separate integer lookup](xip-anc-local-gain-lookup.md) · [ANC thread setup](rtx-thread-descriptor-index.md)

For stock 1.1.0.90, a mode's presence mask controls **which pair slots receive a ramp**. It does not choose the number of steps. Two adjacent call pairs at `0x0c0f84f2` and `0x0c0f8670` pass the result of `0x0c0f99c8` straight to `0x0c0f9810`. These counts apply if the corresponding row reaches this call pair and all helpers return normally. They do not measure duration or attenuation.

| Internal row | Presence mask | Selected slots | Calls in loop | Final calls | Total updates |
| --- | --- | ---: | ---: | ---: | ---: |
| 0 | `0x00` | 0 | 0 | 0 | 0 |
| 1 | `0x07` | 3 | 1536 | 3 | 1539 |
| 2–13 | `0x06` | 2 | 1024 | 2 | 1026 |

See also: [ANC fade-out and whole-slot changes](xip-anc-fade-and-slot-reset.md).

## What changes during the ramp

The first loop sends eight one-bit masks to `0x0c0f8d08`, **independent of the supplied mask**. For each slot it writes a pair of ones to all five banks at `0x200f7554`, with 64 bytes between banks and eight between slots. A separate setup call at `0x0c0f8c4a` invokes `0x0c0f8cec` to fill eight final pairs at `0x200f7694` with ones. The ramp itself does not reset those final pairs.

```c
for (int i = 0; i < 8; ++i)
    for (int b = 0; b < 5; ++b)
        bank[b][i] = pair(1, 1);

float level = 0;
for (int j = 1; j <= 512; ++j) {
    level = f32(level + 1.0f / 512);
    for (int i = 0; i < 8; ++i)
        if (mask & (1 << i))
            update(1, 1 << i, level, level);
    wait_helper(390);
}
for (int i = 0; i < 8; ++i)
    if (mask & (1 << i))
        update(1, 1 << i, 1, 1);
```

Every increment is exactly representable in binary32. The first update uses 1/512, not zero. The 512th uses one, then the last loop writes one again. Even a zero mask takes all 512 passes and calls the helper at `0x0c1b5c50` with argument 390 each time. This does not assign a physical unit to 390. The table counts only the calls to the single-bank update, not waits or initial writes.

## Pair multiplication

The update at `0x0c0f8fbc` stores both inputs in the indexed bank, then calls `0x0c0f8da0`. This reader starts two independent accumulators at one. For each component it multiplies by banks 0 through 4 in order, rounding each product to binary32, then multiplies by the corresponding final factor and rounds again. The caller passes the resulting pair and one-bit mask to `0x0c0b20c8`. Equal values in bank 1 do not by themselves imply equal outputs. The two components are not identified here as physical channels.

With all other factors held at unity, the result follows the ramp exactly. A synthetic counterexample separates the multiply order from a single final rounding: six binary32 factors 0.1, 0.2, 0.3, 0.4, 0.5 and 0.6 give `0x3a3cbe64` after staged products, versus `0x3a3cbe63` when their exact product is rounded once. Six factors of 0.5 in the other component give 1/64.

## Checked file spans

The five literal pools occupy **52 bytes** at unpacked offsets `[0x0e0d04,0x0e0d08)`, `[0x0e0d94,0x0e0da0)`, `[0x0e0e48,0x0e0e58)`, `[0x0e1038,0x0e1044)` and `[0x0e18a8,0x0e18b0)`. These include bank pointers, references on terminal paths and the two ramp constants. Calls through the already checked terminal veneer do not fall through into the pools. The 48 working pairs occupy 384 bytes of RAM, not an additional 384 bytes of file data.

**Reproduce:** `python3 -B analysis/verify_xip_anc_gain_banks.py unpacked.bin`. The checker reads all 14 mode records and replays all 256 masks on the host. It does not execute firmware or establish which mode is active.

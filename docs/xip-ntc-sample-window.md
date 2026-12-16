# Main MCU: NTC sample history and separate quality flags

English | [Русский](xip-ntc-sample-window.ru.md) · [NTC conversion](peripherals.md) · [Cached class policy](peripheral-sampling-state.md) · [Battery sample window](xip-battery-sample-window.md)

The local NTC path in stock **1.1.0.90** has three distinct counters: accepted raw readings, rejected raw readings, and extreme **converter inputs**. A raw reading accepted into the window can still yield an extreme converter input. An interior converter input clears the converter's extreme flag even if its numerical class is 3. These are numeric software conditions, not measured temperatures or electrical limits.

## Latest sample and five halfwords

The sample callback at `0x0c07dce8` stores the low halfword of its second argument at `0x200cef7e`. The later worker at `0x0c07de38` uses that saved word, not a local sample taken inside the worker. The registration at `0x0c0814ae` uses odd pointer `0x0c080111` from file `0x069588`; the registered handler calls the worker at `0x0c080112`. Separate store and read do not prove that the read is fresh.

The five halfwords begin at `0x200cef90`. At `0x0c07de46..0x0c07de6c`, old **32-bit unsigned** accepted count `0x200cef88` chooses the slot, and the added count chooses the direct or average path. The shift and addition at `0x0c07de56..0x0c07de60` subtract five times the quotient derived with `0xcccccccd`, i.e. they implement remainder modulo five. An accepted visit writes that sample and clears the raw quality flag before the converter call.

```text
if raw >= 30:
    slot = accepted_count % 5
    accepted_count = (accepted_count + 1) & 0xffffffff
    ring[slot] = raw
    raw_quality_flag = 0
    sample = raw if accepted_count <= 5 else ((sum(ring) & 0xffff) // 5)
    filtered_sample = sample
    convert(sample, cached_class_out, temperature_out)
```

The `UXTH` at `0x0c07de86` narrows the sum **before** unsigned division by five. That is not the full-width sum in the [battery driver](xip-battery-sample-window.md), and the counter widths also differ. For an ordinary example from zero, accepted samples 600, 605, 610, 615 and 620 enter separately; the sixth, 625, replaces the first and gives mean 615. At `0x0c07de92..0x0c07de9a` the worker stores the selected value at `0x200cef7c`, then supplies separate optional outputs for class `0x200c81c2` and temperature `0x200cef80` to the shared converter.

## Two quality flags, different histories

| Saved item | Location | Meaning in this trace |
|---|---|---|
| Raw rejection count | `0x200cef8c` | On a rejected reading, compare old byte to 4; increment if ≤4, otherwise clear it and set raw quality |
| Raw quality flag | `0x200cef86` | Set at the sixth rejection from zero; cleared on accepted raw input |
| Converter extreme count | `0x200cef9a` | Count successive inputs in the union of the two extreme ranges |
| Converter extreme flag | `0x200cef82` | Set when old extreme count exceeds 3; cleared together with that count on an interior input |
| Cached numeric class | `0x200c81c2` | One optional converter output; not either flag |

For raw values 0–29 the rejection path at `0x0c07de9e..0x0c07deb4` does not write the ring or call the converter. A later accepted input clears the **flag** but does not clear the rejection **count**. For example, interleaving five rejected samples with accepted ones can leave the rejection count at 5 and the flag clear. The next rejection sets the flag and resets that count. This is not a requirement for six consecutive rejected samples.

In the converter, both `sample <= 0x134` and `sample >= 0x620` branch to `0x0c07dd58`; they share one count and the same class 3. A synthetic alternating sequence at the two inclusive edges can thus set the extreme flag on its fifth visit, not five visits to each edge. At `0x0c07dd40..0x0c07dd48`, an interior sample clears that count and flag. For example, `0x538` lies inside this range and still takes class 3. The pair of class/temperature outputs at `0x0c07dd4a..0x0c07dd50` is written **after** these history updates.

The alternate callers at `0x0c07d138` and `0x0c0e586a` pass null for class but a temperature destination. They bypass the five-sample window, yet still share the converter history. In particular, a temperature-only call need not write the cached class even though it can change that history.

## Checked file spans

| Half-open unpacked ranges | Bytes | Direct evidence |
|---|---:|---|
| `[0x065cf0,0x065cf4)` | 4 | Latest raw sample store pointer |
| `[0x065cfc,0x065d00)`, `[0x065d08,0x065d0c)` | 8 | Separate extreme and raw quality getter pointers |
| `[0x065e14,0x065e2c)` | 24 | Six local converter words: table pointer and five history locations |
| `[0x065e34,0x065e38)` | 4 | Cached class getter pointer |
| `[0x065ebc,0x065ee0)` | 36 | Nine worker literals for ring, division, quality and outputs |
| `[0x069588,0x06958c)` | 4 | Registered worker pointer |

The [offline checker](../analysis/verify_xip_ntc_sample_window.py) verifies the pinned 80 bytes, their direct consumers and the synthetic integer sequences. It does not execute firmware, control charging, or use a device.

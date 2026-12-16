# Main MCU: local battery gauge accumulator and rounding

English | [Русский](xip-battery-gauge-accumulator.ru.md) · [Battery reporting](battery-reporting.md) · [Local level history](battery-level-state.md) · [NTC class policy](peripheral-sampling-state.md)

Stock **1.1.0.90** keeps a local integer accumulator and a coarser byte. On the ordinary increasing path, the remainder is saved even when the working index does not change. The stored voltage-bin threshold is a table entry for that index, not a new battery sample. These are local calculations, not a model of charge current, time to charge, state of health, or a phone's display.

See also: [Battery samples: five-slot average and coarse level](xip-battery-sample-window.md).

## Three quantities and their initialization

The initializer at `0x0c076284` installs the voltage-bin table and the two increment tables through getters at `0x0c076944`, `0x0c07694c` and `0x0c076954`. It sets the accumulator to 65,000 (`0x0c0762a8`), working index to 100 (`0x0c0762b0`), and the corresponding threshold to table index 100, 4,440 (`0x0c0762b8..0x0c0762c4`). Those are the initial writes at this point, not a reading or a guarantee of the eventual boot state. The [existing table census](battery-reporting.md#voltage-table-and-smoothing) describes the table bytes separately.

| Quantity | Working location | Ordinary relation after commit |
|---|---|---|
| Accumulator A | `0x200ce5c8` | Kept in integer units, 650 per index |
| Working index G | `0x200ce5a8` | floor(A/650), within 0–100 |
| Companion threshold V | `0x200ce5aa` | `voltage_bins[G]`, not the sample used to select the branch |

The commit routine at `0x0c075c3c` bounds its input at 65,000. It multiplies that bounded value by 100, then uses unsigned multiply-high and right shift at `0x0c075c4a..0x0c075c6c`. With the literal `0x810e35c1` the quotient is exactly floor(A/650) on 0–65,000. It saves A at `0x0c075c5e` and writes G and V at `0x0c075c78..0x0c075c7a` irrespective of index equality. Only a **changed** index takes the change path at `0x0c075c80`; its positive-delta accounting at `0x0c075c90..0x0c075c98` runs only for an increase after the local index handoff. This does not turn the accumulated delta into a cycle count.

```text
A = min(candidate, 65000)
G = (100 * A * 0x810e35c1) >> 47   # unsigned full product
V = voltage_bins[G]
# A, G and V are saved; an unchanged G skips the change path.
```

## Ordinary increments versus separate assignments

The local worker `0x0c0765a0` is called at `0x0c080136` by the routine registered at `0x0c081466`; the latter takes odd pointer `0x0c080135` from file `0x069564`. On the increment path at `0x0c076682..0x0c0766ba`, an old A of 65,000 exits before an increment. A zero working index is first replaced by 1. For the ordinary in-range indices used below, selector 1 takes the halfword from the first already mapped table; another selector takes it from the second. The read at `0x0c0766b6` has four-byte stride. It uses the **current** working index, not the next one.

The ordinary cap is 64,350 = 99 × 650 (`0x0c0766c6`). The common gate at `0x0c0766dc..0x0c0766e2` calls commit only when the candidate accumulator differs from the old value. This is a separate equality test from the commit routine's index comparison. The cap bounds this path, not every path to the gauge.

Two distinct local cases should not be modeled as more table increments:

- With the special flag at `0x200ce5bd` set, `0x0c0767d2..0x0c0767e4` skips the increment. If the driver sample is **≤4,231**, it writes 69 directly into the working byte; above 4,231 that branch does not write 69. Neither branch commits a new accumulator or bin threshold there.
- When the later mode reader returns 1, the post-increment branch at `0x0c0767f4..0x0c07682c` substitutes exactly 39,000 (=60 × 650) for the candidate if the driver sample is **>4,200** and the working index is **≤59**. Equality at 4,200 and a working index above 59 keep the regular cap path. This substitution still goes through the accumulator equality test. A different, already documented convergence path has its own mode-1 arm at `0x0c07682e..0x0c076844`: it selects 650 × the **stored** gauge byte instead of 65,000, not 650 × the current working byte.

## Synthetic local visits

These examples stipulate the ordinary table-increment branch, unchanged selector and no other work between visits. A visit is not a measured interval. The stock table values at index 20 are 86 and 455; the bin threshold at index 20 is 3,732 and at 21 it is 3,739.

| Starting state | Visit | Saved A / G / V |
|---|---|---|
| A=13,000, G=20, selector 1 | First | 13,086 / 20 / 3,732 |
| Same start | Seventh → eighth | 13,602 / 20 / 3,732 → 13,688 / 21 / 3,739 |
| A=13,000, G=20, other selector | First → second | 13,455 / 20 / 3,732 → 13,910 / 21 / 3,739 |
| A=64,340, G=98, either selector | First, steps 11 or 34 | 64,350 / 99 / 4,425 |

The examples do not equate any of these indices with the external reporting scale or assert that the charge path ran on a device.

## Checked file spans

| Half-open span | Direct proof |
|---|---|
| `[0x05dca4,0x05dcbc)` | Reciprocal and five commit-state pointers |
| `[0x05e3d8,0x05e3ec)`, `[0x05e400,0x05e404)` | Six initializer pointers |
| `[0x05e848,0x05e888)` | Sixteen direct local worker literals, including the integer ÷100 multiplier |
| `[0x05e948,0x05e94c)`, `[0x05e950,0x05e954)`, `[0x05e958,0x05e95c)` | Three getter literals, excluding the intervening code |
| `[0x069564,0x069568)` | Registered work callback pointer |

The [offline checker](../analysis/verify_xip_battery_gauge_accumulator.py) pins these 128 bytes and their readers, recalculates the quotient on all 65,001 bounded inputs, and checks synthetic visits using the existing firmware tables. No device or firmware was run.

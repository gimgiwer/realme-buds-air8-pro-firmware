# Main MCU: three local battery qualification counters

English | [Русский](xip-battery-local-qualification.ru.md) · [Gauge accumulator](xip-battery-gauge-accumulator.md) · [Battery reporting](battery-reporting.md) · [Local NTC class policy](peripheral-sampling-state.md)

Three nearby bytes count different local conditions in stock **1.1.0.90**. One qualifies a stored-gauge and sample pair, one qualifies a profile change on a separate local status arm, and one counts successes of the outer gauge worker. Their thresholds are **4, 11 and 4 visits** from zero on the specified continuously qualifying branches. None is a measured duration, a charge-current setting, or proof of a physical charge limit.

## One helper, separate results

The helper at `0x0c075e0c` reads only the driver's saved halfword through `0x0c0fc978` (other getter outputs are null). Let V mean that halfword, not a new sample. The stored gauge G comes from `0x0c07e444`, which returns a byte at `0x200cefb4`. G is the stored gauge, not the current accumulator, the rescaled value, or a phone's bucket. The auxiliary class-policy byte is `0x200ce5d1`.

At `0x0c075e1c..0x0c075e2a` and `0x0c075e9c..0x0c075ec2`, the qualifying conjunction is **auxiliary == 1, G > 78, V > 4,200**. Equality at either numeric boundary fails. On success it increments byte `0x200ce5cd` and compares its **old** value with 2. Thus the fourth qualifying visit from zero first writes 1 to separate byte `0x200ce5be`; the reader at `0x0c0760e4` returns that latch, not the count. Failed qualification clears the count only in this prefix, not the latch. This local result can be superseded later in the helper; it is not the full return-value predicate.

On the distinct **status-7 arm** at `0x0c075e5a..0x0c075e7c` and `0x0c075eea..0x0c075ef4`, **V > 4,400 and G > 98** selects a return result of 1 before the profile counter is reached. Otherwise it checks the existing profile byte at `0x200c8196`. A nonzero profile skips that counter; a zero profile increments `0x200ce5cc` and compares the **old** count with 9. On the eleventh qualifying visit from zero it stores profile 1. The local non-7 join at `0x0c075e90..0x0c075e94` clears the profile counter. We do not infer a physical meaning for status 7 or follow its producer. This branch explains one update of the selector consumed by the [gauge tables](xip-battery-gauge-accumulator.md); it does not change those tables.

## Outer counter is not the conjunction counter

The outer worker at `0x0c076644..0x0c076680` requires all three checks: driver state equal to 1, the enable byte nonzero, and the helper's final result nonzero. The state predicate at `0x0c0fcb1c..0x0c0fcb2a` is exactly a test for 1 on driver byte +4, not a test for any nonzero state. A failed check clears **another** byte, `0x200ce5cf`. For an eligible visit it increments that byte and compares the **new** value with 3. The first three successes from zero continue to the ordinary increment branch at `0x0c076682`, where the failed-check reset also lands. Only the fourth reaches the separate qualification-expiry [accumulator selection](xip-battery-gauge-accumulator.md) and clears the outer count. The outer decision uses the helper's actual return value, not its preliminary inner count or its latch alone.

| Counter | Compare | From zero on continuously qualifying visits |
|---|---|---|
| Prefix pair `0x200ce5cd` | old > 2 | Visits 1–3 save counts 1–3 without asserting the latch; visit 4 asserts it |
| Profile `0x200ce5cc` | old > 9 | Visits 1–10 retain profile 0; visit 11 stores 1 |
| Outer worker `0x200ce5cf` | new > 3 | Visits 1–3 take ordinary increments; visit 4 reaches separate expiry selection and clears the count |

For example, with synthetic G=79, V=4,201 and auxiliary 1, the fourth prefix visit asserts its latch. Changing V to 4,200 fails the prefix and clears its count without a latch write. On the status-7 arm, synthetic V=4,401 and G=99 take its separate return path, while either V=4,400 or G=98 leaves that early path. The table concerns inputs to the local arithmetic only.

## Checked file spans

| Half-open file span | Directly loaded words |
|---|---|
| `[0x05df08,0x05df2c)` | Nine pointers used by the local helper for the paired tests, counters, selector and nearby working flags |
| `[0x05e0ec,0x05e0f0)` | Latch getter pointer |
| `[0x06644c,0x066450)` | Stored-gauge getter base |
| `[0x0e4b2c,0x0e4b30)` | Driver state predicate base |

The [offline checker](../analysis/verify_xip_battery_local_qualification.py) verifies the pinned 48 bytes and verifies the local branch and counter boundaries with synthetic values. It does not execute firmware, operate a device, or characterize charging.

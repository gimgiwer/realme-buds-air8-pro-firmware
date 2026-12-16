# Battery gauge, phone reports and case status (1.1.0.90)

English | [Русский](battery-reporting.ru.md) · [Firmware analysis](firmware-analysis.md) · [NTC and case input](peripherals.md)

**A reported 30 does not necessarily mean the internal gauge reads 30.** If the lower available earbud value is 20, the hands-free reporting path computes bucket 2. One format carries 2; another carries 30. This is a property of the firmware encoders, not a prediction of what any particular phone will display.

This is a static trace of the [unpacked earbud image](firmware-map.md), not a measurement of battery capacity. Code addresses use base `0x0c018000`, flash data `0x2c018000`. Voltage-like values are consistent with mV; the units and accuracy were not calibrated on hardware. Names for internal states are descriptive.

See also: [Battery warning sounds](power-prompts.md).

See also: [Battery level: three independent qualification counters](xip-battery-local-qualification.md).

## From a sample to a local estimate

`0x0c0fc524` is the **sample request**, not the percentage converter. The `APP_BATTERY` timer descriptor at `0x2c21de78` points there with the Thumb bit set. It requests channel 6 via `0x0c099154` with mode −1 and callback `0x0c0fc295`.

- At `0x0c0fc294`, a sample of `0xffff` or a scaled value `v = 5 × sample` of 2800 or less goes to event 6. Otherwise a 16-bit counter selects `old_count % 5` in a halfword ring starting at `0x200f80c2`. From a zero count, the first five readings update fields directly. Starting with the sixth, the callback takes `floor(sum / 5)` over the last five entries and uses the handler at `0x200f80ac + 0x48` if present.
- Initialization at `0x0c0fca2e..0x0c0fca50` sets the comparison values. With these defaults the average gives event 2 above 4460, event 3 strictly between 3100 and 3200, event 4 below 3100, and event 0 otherwise. **Exactly 3100 gives event 0.** The comparisons are at `0x0c0fc314..0x0c0fc354`.
- The getter `0x0c0fc978` exposes the halfword at `0x200f80b2`, a coarse byte at `0x200f80b1` and a state byte at `0x200f80b0` through three optional pointers. In state 0, events 0, 2 and 3 reach `0x0c0fc54e`, which computes `clamp(trunc((v − 3100) / 136), 0, 9)` for normal battery readings. **This is not the phone's 0–9 bucket.** At `0x0c149c38..0x0c149c44`, the coarse value is read and then replaced with the result of `0x0c07ba10` before reporting.

### Voltage table and smoothing

The initializer `0x0c076284` saves the pointer returned by `0x0c076944` at `0x200ce5dc`. It points to 101 strictly increasing little-endian halfwords at `0x2c1c57e0` (file `0x1ad7e0`). Both `0x0c076568` and the updating path `0x0c076150` clamp to the endpoints and select the **first entry ≥ input**. For example, 3911 selects 50, while 3912 selects 51. There is no interpolation in this lookup.

| Index | 0 | 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 100 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Threshold | 3293 | 3680 | 3732 | 3788 | 3843 | 3911 | 4008 | 4127 | 4240 | 4349 | 4440 |

For nonzero indices, `0x0c076150` records the clamped input, stores `650 × index` in the accumulator `0x200ce5c8`, and updates the working byte `0x200ce5a8` on change. At index zero it clears all three fields and returns without the normal notification; callers such as `0x0c07625c` can still copy the resulting zero to the stored gauge via `0x0c07e450`.

On one falling-input path (`0x0c0761e0`), let `old` be the halfword at `0x200ce5aa` and `x` the new reading. For `x < old` the routine increments counter `n` at `0x200ce5c0`. For `n = 1..90` it looks up `floor(n × x / 90) + floor((90 − n) × old / 90)`. The two terms truncate **separately**. Only a strictly lower index triggers an update. A nondecreasing reading or `n > 90` resets the counter. This is not a fixed 90-sample moving average.

### Rising estimate and the 99/100 distinction

The normal reschedule path at `0x0c07602e` posts event `0x16` and requests another callback after 10,000 timer units. Registration at `0x0c081462` leads via `0x0c080136` to `0x0c0765a0`. State 1 at `0x200f80b0` and a nonzero byte at `0x200c8195` select the charging branch. Its ordinary increment path at `0x0c0766a8` reads a halfword with a **four-byte stride** and adds it to the accumulator. These are gauge increments, not charging currents.

| Selector `0x200c8196` | Table | Starting plateau | Step at index 99 |
| --- | --- | --- | ---: |
| 1 | `0x2c1c58ac` | 86 at indices 0–75 | 8 |
| Other | `0x2c1c5a3c` | 455 at indices 0–65 | 27 |

Each table stores 100 four-byte records. The low halfword is read and the high halfword is zero in every record. The two file ranges are `0x1ad8ac..0x1ada3c` and `0x1ada3c..0x1adbcc`; the latter ends at the next SBC storage range. Both tables taper after the plateau. The ordinary cap at `0x0c0766c6` is **64,350 = 99 × 650**. `0x0c075c3c` limits its input to 65,000 and divides by 650, dropping the remainder. A separate path at `0x0c076644..0x0c07667a` counts consecutive passes of three tests, including `0x0c075e0c`. On the fourth success from zero, it posts `0x19` and, if `0x0c07e89c() != 1`, requests 65,000. Otherwise it reconstructs the accumulator from the stored gauge at `0x0c07682e`. The registered `0x19` handler at `0x0c080570` simply returns zero. This does not demonstrate a “charge complete” sound or LED. The fourth success is not the only route to 100.

## What the phone can receive

`0x0c07e444` reads the stored gauge `g` at `0x200cefb4`. `0x0c076084` returns `min(100, floor(100 × g / d))`. The divisor depends on word `C` at `0x200ce5b8`, restored at `0x0c0762e6..0x0c076300`. The update at `0x0c075c90` adds only **positive changes** in the working gauge and passes the result to `0x0c07e418`. This supports a cumulative gain counter, not a verified cycle count or battery-health reading.

| C | d | Result for g = 50 | First g yielding 100 |
| --- | ---: | ---: | ---: |
| 0–10,099 | 99 | 50 | 99 |
| 10,100–20,099 | 96 | 52 | 96 |
| ≥20,100 | 93 | 53 | 93 |

`0x0c07b9d8` reads the low byte of a peer field at `0x201047ee` or returns `0xff` if `0x0c077cc8()` is false. The paired record paths write and consume byte 0 at `0x0c07f8f6` and `0x0c07fa68`. With stable inputs, `0x0c07ba10` takes the lower of the scaled local and available peer values; it rereads the peer when lower. The case is not part of this minimum. For the selected value `p`, the bucket is `b = min(9, floor(p / 10))`.

Event `0x18` (`0x0c08147a` → `0x0c0804e8`) reaches the reporting path when `0x0c077a64()` is zero. `0x0c1494b0` only fills a pending byte at `0x200cdee3` if it is `0xff`; `0x0c1495ac` consumes it and restores `0xff`. The sender `0x0c1494d8` rejects buckets above 9, walks three slots and checks state 4 and a per-slot last-bucket byte at `+0x111`. The formats are alternative paths, not simultaneous promises:

| Selected p | Bucket, `IPHONEACCEV` path | Indicator 2, `BIEV` path |
| --- | ---: | ---: |
| 0–9 | 0 | 10 |
| 10–19 | 1 | 20 |
| 20–29 | 2 | 30 |
| 90–100 | 9 | 100 |

`0x0c14959e` passes `b` to `btif_hf_batt_report` (`0x0c16a684`, format at `0x2c1c47b4`). `0x0c149540` passes `10 × (b + 1)` to `btif_hf_update_indicators_batt_level` (`0x0c16a648`, format at `0x2c1c4808`). The separate `VDBTY` formatter at `0x0c08ee78` computes individual buckets for the two buds and case instead of their minimum.

## Case level, status bit and physical LED

The case record reader `0x0c07c130` separates byte 0 into `level = byte & 0x7f` and `flag = byte >> 7`. A change in **either** field reaches `0x0c07bae8` and posts event `0x1e`. The level cache at `0x200c81be` initially holds `0xff`, which selects the stored fallback via `0x0c07e948`. The flag is cached separately at `0x200cecf8`.

- `0x0c08dcfc` builds component/value pairs. IDs 1 and 2 use the side selectors `0x0c07ba80` and `0x0c07ba9c`, omitting unavailable buds. GPIO `0x18` determines which slot is local. `0x0c07ba5c` maps the clamped bud value to the upper decade as above. ID 3 is the case. Its unavailable branch writes zero; levels 0 and 1 are special rather than rounded to 10. `0x0c08de32` restores bit 7 when the flag is set. For an available case at 20, this path can encode `0x1e` or `0x9e` according to the flag. The bit is consistent with a charging indicator; the electrical meaning is not independently established.
- In the **other direction**, `0x0c07dac0` combines the local working value clamped to 1–100 with a separate status from `0x0c07931c` in bit 7. One branch checks NTC class 3 and the out-of-range flag `0x200cef82`. This is not simply a copy of the case bit.
- The earbud's `<20` checks at `0x0c0765e2` and `0x0c076746` use the scaled **local** value and post event `0x17` on the low paths. Its handler `0x0c080518` sets byte `0x200ce665` only if `0x0c07613c()` is false and both the working and driver readings are ≤3300. These comparisons do **not** locate the case LED logic.

**Product behavior, separate source:** the [RMA2507 guide, PDF page 6](https://image01.realme.net/general/20260611/17811457018956cf8fd95f6d7469593efcf618f1a2375.pdf#page=6) says that opening the lid while the case is not charging shows green for three seconds at ≥20% case charge and red for three seconds below 20%. The sample does not contain a separate case firmware image. No phone display, case LED or charging current was measured.

## Reproduce

Run `python3 analysis/verify_battery_reporting.py unpacked.bin`. The standard-library checker verifies the image hash, selected Thumb instructions and format pointers, prints all three tables, and checks the integer arithmetic against the encoded multipliers. It does not execute firmware or simulate a full charge cycle.

# Main MCU: battery sample window and coarse local level

English | [Русский](xip-battery-sample-window.ru.md) · [Battery reporting](battery-reporting.md) · [Gauge accumulator](xip-battery-gauge-accumulator.md) · [Separate NTC sampling](peripherals.md)

Stock **1.1.0.90** has a five-word battery driver history before the separate gauge calculation. The first five accepted samples from a zero count update the working values directly. On later accepted samples, the callback first writes the new sample into the ring, then takes a mean for its local event test. There is no measured voltage accuracy, elapsed sampling time, or phone display behavior in this trace.

See also: [Battery sampling: one timer and two requested periods](xip-battery-sample-cadence.md).

## The five slots and the 16-bit count

The request wrapper loads odd callback `0x0c0fc295` at `0x0c0fc52a` from file `0x0e4530`. The input of the callback at `0x0c0fc294` is the supplied reading in `r1`. Its initial check excludes the sentinel `0xffff`, then scales by five and tests for a value above 2,800 (`0x0c0fc298..0x0c0fc2a4`). The two rejected cases skip ring and count writes and go to the separate local code-6 branch. This does not assign that branch an electrical or user-interface meaning.

Let D be the working block `0x200f80ac`. At `0x0c0fc2ac..0x0c0fc2d2`, the **old** unsigned halfword count at D+32 determines the slot. The five 16-bit elements start at D+22; the count lies immediately after them. The updated count is also a halfword. The arithmetic uses `0xcccccccd` to divide unsigned values by five, first for the slot and separately for the mean.

```text
slot = old_count % 5
new_count = (old_count + 1) & 0xffff
ring[slot] = (5 * reading) & 0xffff
if new_count <= 5:
    save_direct_working_values(ring[slot])
else if a_local_receiver_is_present:
    mean = floor(sum(ring[0..4]) / 5)
    issue_local_numeric_result(mean)
```

The counter width matters: from old count 65,535 the slot is 0 and the updated count wraps to 0; the next accepted sample again uses slot 0 with updated count 1. This is a static integer consequence, not evidence that a device stayed in this path long enough to wrap. A return to counts 0–5 takes the direct-write path again. The mean at `0x0c0fc2f4..0x0c0fc314` uses the full sum of the five zero-extended halfwords, with no 16-bit reduction before division. That differs from the [separate NTC ring](peripherals.md).

## Direct level versus mean-based result

On the direct path at `0x0c0fc2d4..0x0c0fc2ee`, the scaled value is saved at D+6 and a coarse byte at D+5. To see the byte's exact order, subtract 3,100 in a 32-bit word, multiply unsigned by `0xf0f0f0f1`, take bits 39–46 of the full product as a **signed** byte, then clamp that signed value to 0–9. For ordinary accepted scaled values up to 4,460 this gives the same byte as the clamped quotient of the difference by 136. Do not treat the signed extraction as a conversion to an external level.

The subsequent working-value path at `0x0c0fc54e..0x0c0fc56e` instead uses signed multiply by `0x78787879`, a shift and sign correction for truncation toward zero, then sign-extends the low byte and clamps. The quotient construction is different; the above ordinary-range coarse outputs agree. The optional pointer getter at `0x0c0fc978` reads D+6, D+5 and the distinct byte D+4; it does not calculate the mean on demand.

The initializer at `0x0c0fca2e..0x0c0fca50` writes 3,100 at D+12. The packed word `0x116c0900` writes initial bytes 0 and 9 at D+4 and D+5, plus 4,460 at D+6. Adding `0x380` to that word sets D+8 and D+10 to 3,200 and 4,460. These stored values are local defaults, not observations. The tests at `0x0c0fc314..0x0c0fc354` apply the upper comparison first:

| Mean with these defaults | Local code | Synthetic exact edge |
|---|---:|---|
| Greater than 4,460 | 2 | 4,461 |
| Strictly between 3,100 and 3,200 | 3 | 3,101 or 3,199 |
| Less than 3,100 | 4 | 3,099 |
| Otherwise | 0 | Exactly 3,100, 3,200 or 4,460 |

For example, a ring of five 3,100 values gives mean 3,100 and code 0. Replacing one entry with 3,095 gives 3,099 and code 4; replacing it instead with 3,105 gives 3,101 and code 3. The callback's five direct-write visits are not automatically five deliveries to the receiver. This table describes branches only when the mean is taken and its receiver exists.

## Checked file spans

| Half-open span | Directly loaded words |
|---|---|
| `[0x0e435c,0x0e4368)` | Driver state pointer, unsigned divide-by-five and direct coarse-level reciprocals |
| `[0x0e4530,0x0e4534)` | Odd sample callback pointer |
| `[0x0e4604,0x0e460c)` | Signed coarse-level reciprocal and working-state pointer |
| `[0x0e4994,0x0e4998)` | Getter state pointer |
| `[0x0e4af8,0x0e4afc)`, `[0x0e4b00,0x0e4b04)` | Initializer state pointer and packed defaults |

The [offline checker](../analysis/verify_xip_battery_sample_window.py) checks these 36 bytes, their direct consumers, and the synthetic integer boundaries. It does not execute firmware or request samples.

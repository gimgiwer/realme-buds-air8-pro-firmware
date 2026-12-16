# Main XIP: PNC assist and the custom leakage reducer

English | [Русский](xip-pnc-custom-leak-assist.ru.md) · [Registration pairs](init-audio-peripheral-state.md) · [Assist dispatcher](xip-assist-rate-dispatch.md) · [Earlier leakage trace](hearing-and-ear-scan.md#leakage-a-separate-scalar-measurement)

Firmware **1.1.0.90** registers a `pnc_adapt_anc` selection callback and a result callback that returns zero immediately. The neighboring `custom_leak_detect` result callback is not a stub: it accumulates one local scalar and produces two different outputs, a saved quotient and a first-report indicator. Neither the name PNC nor these outputs identify active noise control, physical leakage or an eartip-fit measurement.

See also: [The FIR leak callback and its configuration flag](xip-fir-anc-leak-assist.md).

See also: [Wind and leakage parameter selection](xip-anc-assist-leak-wd-config.md).

## Which callback slots are actually used

The existing pairs at `0x24224c` and `0x24225c` supply two table pointers for each feature. The first-table selector at `0x0c0f55dc..0x0c0f55f0` calls slot +0 if present for a selected bit, ORs each returned word and retains the low 20 bits. The second-table dispatcher checks slot +`0x10`, then calls slot +`0x1c` only when the checked rate is 16,000 (`0x0c0f64d6..0x0c0f64ec`). Both rate methods return that value; this is a dispatch condition, not live capture. First-table slot +4 is read at `0x0c0f561a`, and second-table slot +`0x0c` at `0x0c0f5654`; both are null for both features and their loops skip them. Other null-looking table words are not classified here.

| Feature | First table +0: selection work | Second table +`0x10`: rate | Second table +`0x1c`: result |
| --- | --- | --- | --- |
| `pnc_adapt_anc` | `0x0c0f7d70` writes 1 at config `+0x30`, returns `0x80007` | `0x0c0f7d68` returns 16,000 | `0x0c0f7d64` returns zero without reading a result or writing state |
| `custom_leak_detect` | `0x0c0f7dbc` writes 1 at config `+0x2c`/`+0x2f8`, zero at `+0x260`/`+0x2bc`, returns `0x80002` | `0x0c0f7db4` returns 16,000 | `0x0c0f7de0` reads the existing local `anc` result, not a lane from the incoming grouped descriptor |

Both selectors call the same [local `AncAssistConfig` getter](init-peripherals.md#anc-configuration-and-capture-controls). The object-level predicate at `0x0c0f711e..0x0c0f7122` recognizes config `+0x30 == 1` alongside other independent flags. Thus the PNC selection has a state effect despite its stub result callback. This is not a proof of a separate PNC DSP kernel or of which feature was selected on hardware.

## Custom leakage: one scalar sampled over time

The callback obtains `anc` result pointer from the record at +4. It reads a binary32 scalar at result `+0xac` and an unsigned status byte at `+0xb0`. Status 0 or 3 returns without advancing either accumulation counter. Other eligible calls increment the interval counter. On count **25** (`0x0c0f7e04..0x0c0f7e0a`), the callback saves `f32(abs(scalar) × 100000)` and clears that counter. A full batch takes ten such samples; the loop at `0x0c0f7e1e..0x0c0f7e34` sums them in order in binary32, then divides by 10. The three-word batch mean store at `0x200f6d00` uses the prior slot index and advances it with a cap of 2. Once index 2 is reached, the next batch replaces slot 2 rather than rotating the earlier slots. These are counts of eligible invocations, not duration.

Status **2** runs the report path **after** possible sampling and batch completion in that same call. It does not require that all three slots were filled. For ordinary finite values with a nonzero denominator, the two distinct calculations are:

```c
float Q = f32(f32(f32(batch_mean[1] + 0.0f) + batch_mean[2]) * 0.5f);
float N = numerator_slot;                 // The image initializer is 2000.0f.
quotient_slot = f32(N / Q);
++report_count;
batch_slot = 0;
if (report_count == 1)
    send_local_indicator(trunc_s32(Q) > 39999 ? 1 : 0);
```

The division at `0x0c0f7e80` uses the binary32 numerator loaded from `0x200cc2d4`, with no additional bound in the traced quotient arithmetic. The quotient is saved at `0x200cc2d0` at `0x0c0f7e90`. Both words were [already documented](init-peripherals.md#anc-configuration-and-capture-controls); the quotient's image initializer is 1.0. Every status-2 report updates the quotient, increments the report counter and resets the batch slot index, even if it is not the first report. Only the first report since clearing the report count reaches the integer comparison at `0x0c0f7eaa..0x0c0f7ebe`. The integer conversion uses **Q**, not N/Q or the most recent scalar. The verified local indicator call ends this analysis; implementation of external reporting is outside scope.

The start helper's explicit zero stores at `0x0c0f7f92..0x0c0f7f9a` reset four counters: report count, interval count, count of stored samples in the batch, and batch slot index. Those four stores do not erase the sample or batch-mean arrays. This does not claim that no other setup work can touch either array.

For example, suppose a status-2 call completes the current batch with all ten stored sample values 50,000, when the prior batch index is 2 and slot 1 holds 30,000. Slot 2 becomes 50,000 **before** the report calculation. Q is 40,000; with initialized N the quotient is about 0.05 (`0x3d4ccccd`); the first indicator is 1. Another status-2 call without a new full batch updates the quotient again, but does not emit a second threshold indicator. Q=39,999 instead gives indicator 0 on the first report. These are synthetic accumulator values, not device measurements.

## Literal evidence

The two sets of directly read first-table fields (+0/+4) and second-table fields (+`0x0c`/+`0x10`/+`0x1c`) account for **40 bytes**; the rest of the table neighborhood is not typed. The selection return words at `[0x0dfd80,0x0dfd84)` and `[0x0dfddc,0x0dfde0)`, the reducer's states at `[0x0dff00,0x0dff24)`, the 100,000 scale at `[0x0dff28,0x0dff2c)`, and the four start-counter pointers at `[0x0dffa8,0x0dffb8)` contribute another **64 bytes**. The checked null-result edge stops at the known terminal call at `0x0c0f7ef6`; no adjacent diagnostic literals are newly typed. The stored Thumb pointers in the witnessed live slots ground the selector, rate and result entries.

**Reproduce:** `python3 -B analysis/verify_xip_pnc_custom_leak_assist.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_pnc_custom_leak_assist.py) pins the stock image, exact slots, local operands and bounded synthetic examples without executing firmware.

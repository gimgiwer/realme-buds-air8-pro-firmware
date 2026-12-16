# ANC: fading a bank versus resetting a whole slot

English | [Русский](xip-anc-fade-and-slot-reset.ru.md) · [Gain banks and upward ramp](xip-anc-gain-banks.md) · [Internal mode rows](xip-anc-mode-records.md)

Stock 1.1.0.90 has two different local operations. The fade changes **bank 1 alone** for each selected slot. The mode-change helper can assign **all five banks** in a single slot to zero or one. Neither operation overwrites that slot's separate final multiplier.

See also: [ANC mailbox: five internal dispatch cases](xip-anc-mailbox-dispatch.md).

## From 511/512 down to zero

At `0x0c0f85c2`, `0x0c0f863e` and `0x0c0f897c`, calls to the presence-mask helper are immediately followed by calls to `0x0c0f98b0`. Unlike the upward ramp, this function does not initialize all eight slots. Its local level starts at one, independent of the current bank contents. It subtracts 1/512 **before** sending the first pair.

On each of 512 passes the function updates bank 1 for the selected bits in ascending order via `0x0c0f8fbc`, then calls the same timing helper with 390 even if the mask is zero. It sends a separate pair of zeros for each selected bit after the loop. Thus each selected slot gets 513 updates: 511/512, 510/512, …, 0, 0. For the stock masks, that gives 0 calls for row 0, 1,539 for row 1 and 1,026 for each of rows 2–13. These are local calls, not elapsed times or acoustic measurements.

## What changes when a row gains or loses a field

The helper at `0x0c0f8240` copies two internal mode rows and saves its third argument as a flag. The pseudocode isolates only whole-slot assignments. Field offsets are in bytes; the second number in each tuple is a one-bit mask. Other operations, including coefficient selection, are omitted. An index of zero is present; only 255 means absent.

```c
for ((field, bit) in [(0x10, 4), (0x00, 1), (0x04, 2)]) {
    if (old[field] == new[field]) continue;
    if (old[field] == 255) {
        if (bit == 2) set_slot(8, 1);
        if (flag) set_slot(bit, 1);
    } else if (new[field] == 255) {
        if (flag) set_slot(bit, 0);
        if (bit == 2) set_slot(8, 0);
    }
}
```

A call to `0x0c0f8e58` writes two ones to each of five banks in one slot. Its counterpart at `0x0c0f8f08` writes two zeros to each. Both recompute the pair through `0x0c0f8da0` and pass the result to `0x0c0b20c8`. Setting all five factors to one preserves the final multiplier in the product; it need not produce one at the output.

The companion bit 8 is not a stock presence bit. It follows the appearance or disappearance of the field at `+0x04` even with a zero flag. With a nonzero flag, 0→1 writes unity in mask order **4, 1, 8, 2**; 1→0 writes zero in order **4, 1, 2, 8**. For 2→6, the coefficient indices change to zero but remain present. There are no whole-slot assignments on that path.

## All ordered row pairs

For each flag condition, the checker compares the field-based model with an independent presence-bit model on all 14 × 14 pairs, including equal rows. Each cell counts how many pairs produce the indicated number of calls to the two whole-slot helpers. The table does not imply that every transition occurs on the device.

| Flag | 0 calls | 1 call | 2 calls | 3 calls | 4 calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 170 | 26 | 0 | 0 | 0 |
| ≠0 | 146 | 24 | 0 | 24 | 2 |

## Checked file spans

The **40 literal bytes** are at `[0x0e03d8,0x0e03e0)` (local mode references), `[0x0e0efc,0x0e0f08)` and `[0x0e0fb0,0x0e0fbc)` (bank base and terminal references), and `[0x0e1930,0x0e1938)` (step and repeated endpoint). The terminal calls preceding both reset pools cannot fall through to the literals.

**Reproduce:** `python3 -B analysis/verify_xip_anc_fade_and_slot_reset.py unpacked.bin`. The analysis is static.

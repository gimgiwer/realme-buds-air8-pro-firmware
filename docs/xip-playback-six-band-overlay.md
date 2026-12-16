# Main XIP: the six-band playback EQ overlay

[Русский](xip-playback-six-band-overlay.ru.md) · [Preset selection and installation](eq-installation.md) · [Record format and compilation](eq-coefficients.md) · [Separate hearing-compensation merge](hearing-compensation-playback-eq.md)

Stock 1.1.0.90 can append six type-1 EQ rows to the primary playback parameter block. The row builder starts with zero gains, joins local saved values by exact frequency, and caps positive gain for three internal context values. These are stored parameters and local branch rules, not user preset names or measured output.

## Six generated rows, separate from the base preset

The builder at `0x0c1a82c0` keeps the original selector separately from the index that chooses the base presets. Its test call at `0x0c1a8350` → `0x0c0843cc` subtracts 4 and accepts an unsigned result at most 2. Thus original selectors **4, 5, 6** can reach the extra-row builder at `0x0c1a8376` → `0x0c084284`, even though the base-preset fallback uses a different index.

The extra-row builder clears a 652-byte parameter block, sets its count to six and builds the following 16-byte rows. Its [existing compiler](eq-coefficients.md) uses the middle float as a frequency. The floating-point literals used to build the rows are consumed in a different order than their placement in the file.

| Generated row | Type | Initial gain | Frequency argument | Q-like field |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 0 | 62 | 0.7 |
| 1 | 1 | 0 | 250 | 0.7 |
| 2 | 1 | 0 | 1,000 | 0.7 |
| 3 | 1 | 0 | 4,000 | 0.7 |
| 4 | 1 | 0 | 8,000 | 0.7 |
| 5 | 1 | 0 | 16,000 | 0.7 |

The six Q-like fields receive the same binary32 word `0x3f333333`. The gain fields remain at the cleared value until an exact frequency match. These are not the six working rows with initial frequencies 500, 1,000, 2,000, 5,000, 8,000 and 8,000 in the [separate initialized compensation area](init-data-map.md). The optional hearing-compensation merge has its own builder and can follow this one.

## Exact frequency join and ordinary local caps

The loop at `0x0c0842e6..0x0c0842fa` reads three local snapshots through `0x0c07e6f0` and compares each snapshot's byte at offset 1 with the original selector. For each matching snapshot, the inner loop compares each generated frequency with the value from an unsigned halfword, converted exactly to binary32 at `0x0c084320..0x0c084336`. These halfwords are paired with signed byte gains in six three-byte entries starting at snapshot offset `+0x86`. Only equality selects a gain at `0x0c084346`. The worker takes the first matching entry within each snapshot. A later matching snapshot can overwrite the same generated row; a row without any match remains zero.

A local byte read at `0x0c1aa534` supplies the context value. If `0x0c077e04` returns nonzero, the low byte from `0x0c1aa528` replaces it. The recognized values `0x0f`, `0x10` and `0x0e` give gain caps **2, 0, 4**, respectively, via the signed comparisons and selections at `0x0c08438c..0x0c0843a4`. Other context values leave the matched gain unchanged. A cap applies only from above, so a negative gain remains negative. These context values are not the overlay selectors and do not identify a physical playback mode.

```c
for (snapshot : three_local_snapshots) {
    if (snapshot.selector != original_selector)
        continue;
    for (row : generated_rows) {
        entry = first_equal_frequency(snapshot.entries, row.frequency);
        if (entry != none)
            row.gain = float(has_cap(context) ? min(entry.gain, cap(context)) : entry.gain);
    }
}
```

For example, with synthetic matched gains +6 at 62 and −3 at 250, context `0x0f` supplies +2 and −3. A matching entry at 1,200 does not move to the generated 1,000 row: there is no nearest-frequency selection or interpolation.

The caller checks the sum of the primary count and six at `0x0c1a8380`. Only a combined count ≤39 takes the copy at `0x0c1a838e`; it appends exactly six 16-byte rows, increments the primary count and leaves the secondary block alone. The following compensation-builder call at `0x0c1a835a` is separate and runs whether this append happened or not. The 39-row append check is not the coefficient compiler's independently documented 40-row limit.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x066710,0x066714)` | Base pointer for the local snapshots read by the optional builder. |
| `[0x06c3ac,0x06c3cc)` | Zero, Q-like field and six frequency literals. |
| `[0x192530,0x192534)` | Pointer for the alternate context byte. |
| `[0x19253c,0x192540)` | Pointer for the first context byte. |

These ranges add 44 typed bytes of stored data; the six parameter rows are generated and are not counted as stored rows. Run `python3 -B analysis/verify_xip_playback_six_band_overlay.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_six_band_overlay.py) verifies the pinned code and data and models the exact join and caps with synthetic ordinary values. It does not execute firmware.

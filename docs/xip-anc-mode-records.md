# Main XIP: internal ANC mode records

[Русский](xip-anc-mode-records.ru.md) · [Nine default coefficient records](xip-audio-tail.md#nine-anc-iir-defaults) · [IIR bank preparation](xip-anc-iir-bank-preparation.md)

Stock 1.1.0.90 has 14 internal ANC mode rows. Each row is seven little-endian 32-bit words. The copy, presence-mask reader, coefficient-index callers and class reader expose different parts of the same row. The count does not establish 14 user-selectable modes.

See also: [ANC gain banks and a 512-step ramp](xip-anc-gain-banks.md).

## Stored rows and presence mask

The row-copy helper at `0x0c0f9988` admits unsigned indices 0 through 13. It loads the base `0x2c21dafc`, forms a 28-byte stride as (8i − i) × 4, then copies four words followed by three at `0x0c0f999c..0x0c0f99a8`. The independent census at `0x0c0f9938` also advances by 28 bytes. It counts zero words, using the inline 255 for row 0's first word and reading the other stored words. The ordinary stock census finishes at row 13. This is separate from the presence mask: a zero coefficient index is not absent.

The presence-mask reader at `0x0c0f99c8` uses the same base, stride and bound. It compares five full words with `0xff` (255). A non-sentinel word adds the bit in the table below. The presence helper does not read `+0x14` or `+0x18`.

| Row offset | Presence bit | Other checked use |
| --- | ---: | --- |
| `+0x00` | `0x01` | Coefficient index for selector mask `0x01`. |
| `+0x04` | `0x02` | Coefficient index for selector mask `0x0a`. |
| `+0x08` | `0x40` | Always `0xff` in the stock table. |
| `+0x0c` | `0x10` | Always `0xff` in the stock table. |
| `+0x10` | `0x04` | Coefficient index for selector mask `0x04`. |
| `+0x14` | — | Always `0xff`; the copy and zero census do not identify a more specific role. |
| `+0x18` | — | Separate internal class word. |

All values in the seven offset columns below are hexadecimal, including the absent marker `ff`. Rows 8 and 11 are byte-identical, as are rows 9 and 12; this does not establish that each pair shares all runtime state.

| Row | +00 | +04 | +08 | +0c | +10 | +14 | +18 | Presence mask |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | ff | ff | ff | ff | ff | ff | 00 | 00 |
| 1 | 01 | 01 | ff | ff | 01 | ff | 02 | 07 |
| 2 | ff | 02 | ff | ff | 02 | ff | 01 | 06 |
| 3 | ff | 03 | ff | ff | 03 | ff | 01 | 06 |
| 4 | ff | 04 | ff | ff | 04 | ff | 01 | 06 |
| 5 | ff | 05 | ff | ff | 05 | ff | 01 | 06 |
| 6 | ff | 00 | ff | ff | 00 | ff | 01 | 06 |
| 7 | ff | 06 | ff | ff | 06 | ff | 01 | 06 |
| 8 | ff | 07 | ff | ff | 07 | ff | 03 | 06 |
| 9 | ff | 08 | ff | ff | 08 | ff | 03 | 06 |
| 10 | ff | 01 | ff | ff | 01 | ff | 01 | 06 |
| 11 | ff | 07 | ff | ff | 07 | ff | 03 | 06 |
| 12 | ff | 08 | ff | ff | 08 | ff | 03 | 06 |
| 13 | ff | 0c | ff | ff | 0c | ff | 01 | 06 |

```c
uint32_t mode_presence(const uint32_t row[7]) {
    const uint32_t bits[] = {1, 2, 0x40, 0x10, 4};
    uint32_t mask = 0;
    for (unsigned i = 0; i < 5; ++i)
        if (row[i] != 0xff)
            mask |= bits[i];
    return mask;
}
```

## Coefficient selection is separate from row presence

The old/new row-copy calls at `0x0c0f824e` and `0x0c0f825e` feed comparisons in order `+0x10`, `+0x00`, `+0x04`. Their ordinary changed-index branches call the same selector `0x0c0ad284` with masks `0x04`, `0x01`, `0x0a` at `0x0c0f830c`, `0x0c0f82e0`, `0x0c0f82fe` respectively. A second local caller copies the current row at `0x0c0f880a`, checks each of the same three words against `0xff` and passes the same offset-specific masks at `0x0c0f8822`, `0x0c0f8834`, `0x0c0f8850` for `+0x00`, `+0x10`, `+0x04` respectively. Both pass the low byte of the index. The equality of `+0x04` and `+0x10` in all stock rows does not merge their selector masks.

For example, row 6 has index zero for masks `0x0a` and `0x04` and returns presence `0x06`. Row 13 stores index 12 for those same two masks, but the selector compares its index with 8 before choosing a coefficient table. Neither the stored 12 nor the 14-row mode table extends the nine-default coefficient bank. These are separate namespaces for row index, coefficient index, presence bits and selector mask.

The short reader at `0x0c0f9a24` returns the full word at `+0x18` for the supplied row. The ordinary transition compares old and new class words read at `0x0c0f8484` and `0x0c0f848c` separately from the coefficient comparison; for example, `0x0c0f849c` compares the old class with 2. That supports the internal class role, not physical channel names or a mapping to app controls.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x0e1978,0x0e197c)` | Zero-census table pointer. |
| `[0x0e19bc,0x0e19c0)` | Whole-row copy table pointer. |
| `[0x0e1a18,0x0e1a1c)` | Presence-mask table pointer. |
| `[0x0e1a34,0x0e1a38)` | Class-reader table pointer. |
| `[0x205afc,0x205c84)` | Exactly 14 rows of 28 bytes. |

These ranges add 408 typed data bytes, without recounting any coefficient-bank bytes. Three statically proven terminal calls, `0x0c0f9974`, `0x0c0f99b6` and `0x0c0f9a12`, reach the existing non-returning veneer `0x0c1b60c0`. Stopping the walk at those calls removes 40 false instruction-candidate bytes; only the four independently referenced table pointers are annotated here. No new code roots are needed. Run `python3 -B analysis/verify_xip_anc_mode_records.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_anc_mode_records.py) checks the pinned instructions, pointers and every stored word without executing firmware.

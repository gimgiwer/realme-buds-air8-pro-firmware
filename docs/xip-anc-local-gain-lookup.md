# Main XIP: ANC local gain-step lookup

[Русский](xip-anc-local-gain-lookup.ru.md) · [ANC assist core](xip-anc-assist-core.md) · [Separate capture-gain balance](xip-analog-input-gain-balance.md)

Stock 1.1.0.90 converts one local ANC offset into two integer settings: a request biased by 512 and a paired step selected from a 25-row table. This is a static lookup, not a reconstruction of actual ANC attenuation or a user volume setting.

## Which rows the helper reads

The ordinary caller at `0x0c0f8bac` passes two distinct destinations for this pair to `0x0c0f8a94`: its second and fourth arguments. The helper calls `0x0c07b114` at `0x0c0f8ace`. That getter copies a working word without numeric conversion. On its normal successful return, `0x0c0f8ad4..0x0c0f8ae4` reads that word, adds `0x200` (512) and writes the biased request to the second destination before the table comparison.

The loads at `0x0c0f8ae2` and `0x0c0f8afa` share the word at `0x0c0f8b48`, which points to `0x2c21da78`. Each little-endian row has a signed 16-bit threshold followed by a signed 16-bit paired step. The first comparison uses the inline threshold `0x16a` (362), which also appears in row 0. For later rows, `0x0c0f8af2` reads the threshold at base plus four times the index. The signed branch at `0x0c0f8af8` advances only when the request is strictly greater. Thus a request at or below 362 uses row 0, and a request equal to any later threshold stays on that row.

At a match, `0x0c0f8b00` sign-extends the second halfword and `0x0c0f8b04` stores it to the fourth destination. A request strictly above 723 exhausts all 25 rows and takes the neutral 512 store at `0x0c0f8b3c..0x0c0f8b44`. It does not choose the final row, and it does not change the already written request. The pseudocode isolates these two outputs from the other local settings handled by the same helper.

```c
int32_t request = offset + 512;  // Ordinary signed internal offsets.
*out_request = request;
for (int i = 0; i < 25; ++i) {
    int32_t threshold = i == 0 ? 362 : rows[i].threshold;
    if (request <= threshold) {
        *out_pair = rows[i].paired_step;
        return;
    }
}
*out_pair = 512;
```

## Table symmetry and boundary examples

The first column increases strictly from 362 to 723. The second runs through the first column in reverse, so the middle row is (512, 512). For every row i, both stored values exactly match truncating the mathematical pair 512 × 10^(δ/20) and 512 × 10^(−δ/20), where δ = (i − 12)/4. This is a fit to the stored values, not code that computes those exponents or proof of decibels at the ear.

| Synthetic offset | Biased request stored | Paired step stored | Selection |
| ---: | ---: | ---: | --- |
| −160 | 352 | 723 | Below the first threshold. |
| −150 | 362 | 723 | Equal to the first threshold. |
| −149 | 363 | 702 | Next threshold is 373. |
| −1 | 511 | 512 | Next threshold is 512. |
| 0 | 512 | 512 | Equal to the middle threshold. |
| +1 | 513 | 497 | Next threshold is 526. |
| +211 | 723 | 362 | Equal to the final threshold. |
| +212 | 724 | 512 | Above the final threshold; neutral fallback. |

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x0e0b48,0x0e0b4c)` | Shared PC-relative pointer to the 25-row table. |
| `[0x205a78,0x205adc)` | Exactly 25 pairs of signed halfwords. |

These ranges add 104 typed data bytes. The [checker](../analysis/verify_xip_anc_local_gain_lookup.py) pins the stock image, checks the instructions and all rows, and models each exact threshold and its two neighbors without executing firmware. Run `python3 -B analysis/verify_xip_anc_local_gain_lookup.py unpacked.bin` with Capstone 5.

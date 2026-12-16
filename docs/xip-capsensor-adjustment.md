# Capsensor calibration code adjustment

English | [Русский](xip-capsensor-adjustment.ru.md) · [Calibration phases and accumulation](capsensor-calibration-arithmetic.md) · [Capacitive sensing](capsensor.md)

The helpers at `0x0c10eb98` and `0x0c10ec5c` in 1.1.0.90 choose a lower or higher calibration code. The phase worker passes a sample word in `r0`, but both helpers replace it with a register ID before the first read and never consume the incoming word. Their decisions use the zero-extended slot argument in `r1`, register readback, and the slot's working codes. This does not assign physical units to either code or identify an electrode.

## Register and record selection

The down helper is called when phase 2 accepts a reference or phase 3 finishes (`0x0c10f582`, `0x0c10f5b4`). The up helper is called when phase 1 accepts or phase 4 finishes (`0x0c10f524`, `0x0c10f4d0`). Both read ID `i+0x0c` through `0x0c09fa14`. If bit 10 is set, the current code is the low ten bits. If not, they read ID `i+0x14` and take its returned halfword without a second mask. All branches request a write through `0x0c09fad4` to the first ID. It is the write request, not measured hardware readback.

| Working field (base `0x20102f78` + 48 bytes per slot) | Behavior |
| --- | --- |
| Reference halfword +`0x10` | If different from the current code, write reference OR `0x400` only when the reference is strictly lower for down or strictly higher for up. Otherwise write `0x400` alone. |
| Down cache +`0x20`, up cache +`0x00` | When current equals reference, a nonzero cached code uses the same strict direction comparison. Failure leaves the cache unchanged and requests `0x400`. |
| Empty cache and equal reference | Generate a code, store it in the chosen halfword and request that code OR `0x400`; there is no second raw-code direction comparison on this path. |

The direction checks compare unsigned **raw halfwords**. The weight tables are used only for generation. The integer helper `0x0c10e988` sums selected low-ten-bit weights: 1, 2, 4, 8, 8, 16, 32, 64, 128 and 256. Down subtracts 11 with floor 1; up adds 11 with ceiling 519. The encoder at `0x0c10e9d8` scans bits 9 down to 0, sets each bit whose weight fits the remaining amount, and subtracts that weight. Equal weights at bits 3 and 4 are distinct entries; the higher bit is tried first.

## Cross-bit correction

If the provisional integer-generated code clears bit 9 when adjusting down (`0x0c10ec26..0x0c10ec42`), or sets bit 9 when adjusting up (`0x0c10ecec..0x0c10ed08`), the helper replaces it. It recomputes the original code with the existing float32 sum at `0x0c10e09c`, subtracts or adds the exact binary32 literal `0x3fc51eb8` (about 1.54), then greedily encodes with the float weights at `0x0c10e0f0`. That encoder also scans high bits first, compares the weight with the remaining amount and subtracts only a weight it selects. It does not choose the nearest code. A normal reference or cache write does not take this correction path.

## C-like reconstruction

The names are descriptive. The pseudocode models one visit, with read helpers supplying their halfwords. The working halfwords begin at zero in the machine stack before those reads. The sums test the ten low bits; the float model adds selected weights in increasing bit order, rounds each operation to binary32, and encodes in decreasing bit order.

```c
void adjust(unsigned i, bool up) {
    unsigned id = i + 0x0c;
    uint16_t word = read_word(id);
    uint16_t c = word & 0x400 ? word & 0x3ff : read_word(i + 0x14);
    Record *r = record48(i);
    uint16_t chosen = r->ref_code;
    if (chosen == c) {
        uint16_t *cache = up ? &r->up_cache : &r->down_cache;
        chosen = *cache;
        if (chosen == 0) {
            unsigned k = sum_bits_u32(c, code_weights);
            unsigned k2 = up ? min(k + 11, 519) : (k > 11 ? k - 11 : 1);
            chosen = greedy_u32_descending(k2, code_weights);
            bool before = (c & 0x200) != 0;
            bool after = (chosen & 0x200) != 0;
            if (before != after && after == up) {
                float v = sum_bits_f32(c, float_weights);
                chosen = greedy_f32_descending(v + (up ? 1.54f : -1.54f),
                                              float_weights);
            }
            *cache = chosen;
            write_word(id, chosen | 0x400);
            return;
        }
    }
    bool in_direction = up ? chosen > c : chosen < c;
    write_word(id, (in_direction ? chosen : 0) | 0x400);
}
```

For equal current/reference and an empty cache, down from `0x200` provisionally produces `0x1e5`; clearing bit 9 switches to the float path and the cached code is `0x144`, so the write word is `0x544`. Up from `0x1ff` provisionally produces `0x222`; setting bit 9 triggers the correction and yields cache `0x2c2` and write word `0x6c2`. These are synthetic inputs to the reconstruction. The checked arithmetic does not establish a physical step size, direction of voltage change or successful register access.

## Checked file spans

| Half-open unpacked range | Content and use |
| --- | --- |
| `0x207494..0x2074bc` | Ten integer weights, separate from the already mapped float weights at `0x20746c`. |
| `0x0f69d4..0x0f69d8` and `0x0f6a2c..0x0f6a30` | Integer table pointer for the sum and the encoder. |
| `0x0f6144..0x0f6148` | Float table pointer for the encoder. |
| `0x0f6c54..0x0f6c5c` and `0x0f6d1c..0x0f6d24` | Two copies of the slot-bank pointer and float correction literal, one pair per direction. |

Run `python3 -B analysis/verify_xip_capsensor_adjustment.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_capsensor_adjustment.py) pins the digest, checks instructions and table words, and models nominal direction and boundary cases without running firmware.

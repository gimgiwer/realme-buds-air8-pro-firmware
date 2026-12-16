# Capsensor calibration phases and arithmetic

English | [Русский](capsensor-calibration-arithmetic.ru.md) · [Capacitive sensing](capsensor.md) · [Gesture baseline filter](capsensor-baseline-math.md)

The local baseline calibration at `0x0c10f450` in 1.1.0.90 separates phase bytes, sample records, calibration records and visit counters. It runs on digital sample words; the acceptance interval below is not a touch trigger or a raw electrode threshold. The caller at `0x0c10f73c` passes the sample-buffer base and slot count after updating the working buffer.

See also: [Capsensor calibration code adjustment](xip-capsensor-adjustment.md).

## Phase and slot layout

| Address or stride | What the loop uses |
| --- | --- |
| Caller sample base, 36 bytes | Unsigned sample word at +`0x10`. |
| `0x200cd9dc`, 1 byte | Phase byte per slot. |
| `0x20102f78`, 48 bytes | Three consecutive 16-byte subrecords. Reference code is a halfword at +`0x10`; derived float fields at +`0x14` and +`0x18`, accumulator word at +`0x1c`. |
| `0x20103104`, 4 bytes | Per-slot visit word. It is compared as signed. |
| `0x201030fa` | Shared byte cleared whenever a visited slot is already in phase 0. No scan checks whether all slots have completed. |

- At `0x0c10f4da` and `0x0c10f534`, phases 1 and 2 require the scaled word to be strictly between 5 and 8. With binary32 round-to-nearest, the input interval is 524,288–838,859 inclusive. Values 524,287 and 838,860 fail; the latter scales to exactly 8. An out-of-range word routes to the SDM initialization diagnostic at `0x2c1c19e4`.
- On acceptance, both phases store a reference and clear its accumulator. Phase 1 calls `0x0c10ec5c`, writes phase 3 and explicitly clears the visit word at `0x0c10f530`. Phase 2 calls `0x0c10eb98` and writes phase 4 without another explicit visit reset in that branch.
- Phases 3 and 4 increment the visit word, call the accumulator at `0x0c10ea30`, then reload and compare the visit word at `0x0c10f5a6` and `0x0c10f4c0`. Nine does not advance; at ten the ordinary path clears the count and advances. Phase 3 calls `0x0c10eb98` before storing 2; phase 4 calls `0x0c10ec5c` before storing 0. The visit count is not elapsed wall time.

## C-like reconstruction

The names are descriptive. The reconstruction shows the ordinary finite, in-range arithmetic; each float operation is binary32 and the casts to signed integer truncate toward zero. `as_i32` reinterprets a low 32-bit word. The caller's zero-length exit and the effects inside the diagnostic and adjustment helpers are omitted. The phase 3 and 4 transition paths reload the sample after the accumulator call.

```c
float scale_sample(uint32_t x) {
    return ((float)x / 1048575.0f) * 10.0f;
}

void visit_slot(unsigned i, byte *samples) {
    uint8_t phase = state[i];
    Cal *r = cal_record(i);

    if (phase == 0) {
        shared_active = 0;
    } else if (phase == 1 || phase == 2) {
        uint32_t word = load_u32(samples + 36 * i + 0x10);
        float s = scale_sample(word);
        if (!(5.0f < s && s < 8.0f))
            diagnostic_path(word);
        else {
            r->ref_code_value = sum_code_bits(r->ref_code);
            r->ref_sample = s;
            r->ref_acc = 0;
            if (phase == 1) {
                adjust_a(word, i);
                state[i] = 3;
                visits[i] = 0;
            } else {
                adjust_b(word, i);
                state[i] = 4;
            }
        }
    } else if (phase == 3 || phase == 4) {
        ++visits[i]; // uint32_t storage
        accumulate(samples, i, phase);
        if (as_i32(visits[i]) > 9) {
            visits[i] = 0;
            uint32_t word = load_u32(samples + 36 * i + 0x10);
            if (phase == 3) {
                adjust_b(word, i);
                state[i] = 2;
            } else {
                adjust_a(word, i);
                state[i] = 0;
            }
        }
    }
}

void accumulate(byte *samples, unsigned i, uint8_t phase) {
    Record *ref = record16(3 * i + 1);
    Record *out = record16(3 * i + (phase == 4 ? 2 : 0));
    out->code_value = sum_code_bits(read_u16_id(i + 0x0c) & 0x3ff);
    out->sample = scale_sample(load_u32(samples + 36 * i + 0x10));
    float diff = (ref->code_value + ref->sample) -
                 (out->code_value + out->sample);
    int32_t delta = (int32_t)((diff * 1048575.0f) / 10.0f);
    int32_t total = as_i32(out->acc + (uint32_t)delta);
    int32_t count = as_i32(visits[i]);
    out->acc = (uint32_t)(count > 9 ? total / count : total);
}
```

The helper resolves the sample with the same 36-byte stride. It uses 16-byte subrecord selectors `3*i`, `3*i+1` and `3*i+2` at `0x0c10ea90..0x0c10eaa0`. The two floats at +`0x04` and +`0x08` are written each visit. The signed accumulator at +`0x0c` is updated for every visit; `0x0c10ead2..0x0c10eae0` divides only when the count exceeds 9. There is no divide in the first nine ordinary visits. For an accumulated total of −37 at visit ten, the stored quotient is −3, not −4.

## Checked file spans

| Half-open unpacked range | Content and use |
| --- | --- |
| `0x0f75dc..0x0f75f4` | Scaler word `0x497ffff0`, four state/record/counter pointers and the diagnostic pointer, loaded by the phase worker. |
| `0x0f6af0..0x0f6afc` | Scaler, record base and visit base loaded by the accumulator. |
| `0x0f60e8..0x0f60f0` | Float zero and table pointer for the low-ten-bit sum at `0x0c10e09c`. |
| `0x20746c..0x207494` | Ten float32 weights at `0x2c21f46c`: about 0.14, 0.28, 0.56, 1.12, 1.12, 2.24, 4.48, 8.96, 17.92, 24.64. The sum adds selected weights in increasing bit order, starting at zero. |

Run `python3 -B analysis/verify_capsensor_calibration_arithmetic.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_capsensor_calibration_arithmetic.py) checks the pinned digest, the phase and helper instructions, data words and acceptance boundaries. The firmware did not run.

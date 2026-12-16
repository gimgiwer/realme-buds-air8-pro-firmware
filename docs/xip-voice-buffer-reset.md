# Main XIP: reset of voice noise-suppression buffers

English | [Русский](xip-voice-buffer-reset.ru.md) · [CP module callbacks](cp0-code.md) · [Voice DSP configuration](ram1-voice-dsp.md)

In **1.1.0.90**, a noise-suppression parameter callback on CP slot 0 calls a reset helper in Main XIP. The helper copies 24 configuration bytes, clears three local buffer spans per group and seeds a separate array with **0.002** rounded to binary32. The trace concerns local state reset, not the contents of the parameter block or the model package.

## Call chain

The `ns_3mic_vpu` callback table at file `0x050290` includes the Thumb pointer to `0x002071c4`. Its third argument is checked against 208 at entry. On that route `0x002071d2..0x002071da` passes the pointer from the callback context at +`0xe0` and an inline source at +`0x0c` to the veneer `0x0020e0c0`. That veneer loads `0x0c108a15` from file `0x02b1f4`, preserving the arguments when it branches to `0x0c108a14`. The caller does not branch on this helper’s return; its next instruction reloads an independent state pointer.

The helper returns `0x80000010` if either argument is null. Otherwise `0x0c108a20..0x0c108a26` requests a 24-byte copy from the second argument into the buffer pointed to by state +`0x10`. The veneer `0x0c1b6510` targets `0x002b3014`, which branches to the [RAM1 byte-copy shim](ram1-utilities.md#memory-and-flash-support).

## Three clear spans and a seed span

The first two words of the helper state supply the group count `G` and words per span `N` at `0x0c108a2a`. For group `i`, the three buffer pointers come from state offsets `0x14 + 4*i`, `0x20 + 4*i` and `0x2c + 4*i`. At `0x0c108a48..0x0c108a7c` the helper checks each pair of half-open spans of length `4*N` bytes. When they are all disjoint it requests three zero fills via `0x0c1b5ce0`. If any pair intersects it alternates three 32-bit zero stores in the same loop at `0x0c108ab8..0x0c108ac8`. Adjacent spans count as disjoint. Both routes clear the same union of bytes for valid aligned buffers.

After the group loop, `0x0c108a9e..0x0c108aac` writes `N` copies of `0x3b03126f` through the pointer at state +`0x38`. If `G` is zero it skips the group loop but still seeds the array when `N` is nonzero. If `N` is zero it skips the clears and the seed writes. At `0x0c108aae..0x0c108ab4` it sets state +`0x0c` to zero and returns zero. This does not identify a physical microphone or the DSP quantity represented by the seed array.

C-like sketch for valid aligned buffers, with address sums that do not wrap:

```c
if (!state || !source) return 0x80000010;
copy_bytes(load_ptr(state, 0x10), source, 24);
G = load_u32(state, 0);
N = load_u32(state, 4);
if (N != 0) {
    for (i = 0; i < G; ++i) {
        A = load_ptr(state, 0x14 + 4*i);
        B = load_ptr(state, 0x20 + 4*i);
        C = load_ptr(state, 0x2c + 4*i);
        if (pairwise_disjoint(A, B, C, 4*N)) {
            zero_bytes(A, 4*N);
            zero_bytes(B, 4*N);
            zero_bytes(C, 4*N);
        } else {
            for (j = 0; j < N; ++j) {
                A[j] = 0;
                B[j] = 0;
                C[j] = 0;
            }
        }
    }
    seed = load_ptr(state, 0x38);
    for (j = 0; j < N; ++j) seed[j] = 0x3b03126f;
}
store_u32(state, 0x0c, 0);
return 0;
```

## Byte evidence

| Unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x02b1f4, 0x02b1f8)` | 4 | CP veneer’s odd Main XIP reset pointer |
| `[0x0f0adc, 0x0f0ae4)` | 8 | Binary32 seed and null-argument return word |
| `[0x19e51c, 0x19e520)` | 4 | Main XIP byte-copy veneer’s odd RAM1 pointer |

Run `python3 -B analysis/verify_xip_voice_buffer_reset.py unpacked.bin` with Capstone 5. The checker verifies the pinned image, callback and literal references, the branch/store operands and synthetic span cases. It does not execute the firmware or inspect the copied configuration.

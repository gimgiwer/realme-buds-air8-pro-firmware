# Main RAM2: rate expansion repeats complete PCM groups

[Русский](ram2-rate-expansion.ru.md) · [Rate callbacks](ram2-utilities.md#sample-rate-processing-callbacks) · [Signed-16 reduction](ram2-resample-recurrence.md)

The linked RAM2 callback at `0x002c3000` expands interleaved samples by repeating each complete group before filtering. It neither alternates individual lanes nor inserts zero groups. The reverse traversal accommodates an ordinary shared input/output base. These are local PCM semantics for stock 1.1.0.90, not a radio format or measured playback result.

## Wrapper arguments

Playback calls at `0x0c0ffbc0` and `0x0c0ffc02` reach veneer `0x0c1b58d0`. It loads odd wrapper pointer `0x002c32b9` from file `0x19d8dc`. A playback call goes through the wrapper's installed callback; this does not assert that every call selects rate expansion.

At `0x002c32c8..0x002c32cc` the wrapper loads state and the live callback from object offsets +0x14 and +0x18. It preserves the input pointer in r1, output pointer in r2, and input element count N in r3. At `0x002c32ba..0x002c32c6` it supplies width selector, number of adjacent lanes C and repetition factor F from object offsets +0x08, +0x0c and +0x10. The count is in elements, not bytes or interleaved groups.

## Group repetition and handoff

For positive counts with complete groups, the outer index starts at N−C and decreases by C. Within each group, the source starts at that same index for every repetition. The first destination position is k×F and each repetition advances by C. Thus, for N=4, C=2 and F=3, input groups (10, −20) and (30, −40) yield three copies of the first pair and three of the second, in that order. The callback then presents all 12 elements to the filter; the example values describe the buffer **before** filtering.

```c
for (int k = N - C; k >= 0; k -= C)
    for (int j = 0; j < F; ++j)
        for (int i = 0; i < C; ++i)
            dst[k*F + j*C + i] = src[k+i];

return filter_for_width(state, dst, N*F);
```

| Selector | Copy evidence | Tail call and next format |
| --- | --- | --- |
| 16 | `0x002c311e..0x002c312e` copies halfwords; `0x002c30bc..0x002c30d2` uses pairs of halfwords and an odd final element on the faster loop. Copy factor is read as a signed halfword at `0x002c302c`. | `0x002c311a → 0x002c47d0 → 0x0c0e1c18`, signed halfwords |
| 24 | `0x002c3238..0x002c3244` copies one word at a time; `0x002c31c4..0x002c31de` uses word pairs and an odd final element on the aligned loop. | `0x002c322a → 0x002c4640 → 0x0c0e1cf4`, signed words converted to binary32 at `0x0c0e1d1c` |
| 32 | `0x002c3278..0x002c3294` uses word loads and stores, preserving the binary32 bit patterns during copying. | `0x002c32b4 → 0x002c48b0 → 0x0c0e1dc4`, binary32 gain multiplication at `0x0c0e1de2..0x0c0e1dea` |

The count multiplication happens at `0x002c3110`, `0x002c3220` and `0x002c32aa`, using the full factor word. For the ordinary positive factors 2, 3, 4 and 6, this agrees with the halfword used to control the signed-16 copy loop. The tail calls pass the destination as the filter buffer. The separate reduction callback documented above filters **before** selecting groups, not after. This trace does not infer a rate, physical lane identity or filtered output from the repetition logic alone.

The binary32 filter has a separate frame-count diagnostic path. The load at `0x0c0e1e48` supplies the label address; the call at `0x0c0e1e4a` follows the previously verified terminal path `0x0c1b60c0 → 0x002b4a48`. The following alignment instruction is not reached on this path; this says nothing about other diagnostic calls.

## Checked file spans

| Half-open unpacked range | Verified word |
| --- | --- |
| `[0x0160d4,0x0160d8)` | 24-selector filter veneer pointer `0x0c0e1cf5` |
| `[0x016344,0x016348)` | 32-selector filter veneer pointer `0x0c0e1dc5` |
| `[0x0c9e50,0x0c9e54)` | Frame-count label pointer `0x2c1bfc10` |
| `[0x19d8dc,0x19d8e0)` | Wrapper veneer pointer `0x002c32b9` |
| `[0x1a7c10,0x1a7c3b)` | Frame-count diagnostic text and its terminating NUL, not code or a measurement. |

The 16-selector veneer word at `0x016264` was already typed. The four new words and diagnostic text add 59 bytes. Run `python3 -B analysis/verify_ram2_rate_expansion.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram2_rate_expansion.py) verifies the pinned code and literals and checks synthetic groups without executing the firmware.

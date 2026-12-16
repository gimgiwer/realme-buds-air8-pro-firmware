# Sensor FFT: the ordered swaps are mixed-radix digit reversal

[Русская версия](sensor-fft-permutation.ru.md)

The three stored Sensor Hub permutation tables in stock 1.1.0.90 encode **ordered swaps of complete complex positions**. Replaying all swaps gives mixed-radix digit reversal. The 128- and 256-position maps are not their own inverses. This describes the local reorder step of the real FFT's complex kernel, not the contents of the incoming PCM or a measurement.

See also: [Sensor complex FFT: the first split and the 64-point worker](sensor-complex-fft-radix-entry.md).

## How the code uses each halfword

The [real FFT initializers](sensor-real-fft-forward-layout.md) set the complex length M to half the real length N and install the permutation pointer and halfword count from the selected [descriptor](sensor-tables.md). The compiled callers for N=128, 256 and 512 use M=64, 128 and 256 respectively. The observed AEC wrapper selects N=512; the separately traced 256-point event transform has a different plan.

In the real forward route, the shuffle starts with the loads of count and pointer at `0x00540ff2/0x00540ff4`. Its body at `0x00540ffe..0x00541038` loads two halfwords and shifts each right by two at `0x00541006/0x0054100a`. Those are **scalar word indices** into the interleaved complex buffer. The same operation swaps the next word at each position, preserving each real/imaginary pair. The complex path used by the observed inverse route reads the same descriptor fields and uses the equivalent loop at `0x00540d9a..0x00540dce`. Both consume the entries in increasing table order.

Every stored offset in these tables is divisible by 8. Dividing by 8 gives the complex index; shifting by two in the instructions yields its even scalar index. The adjacent scalar word is the imaginary part. The count is a count of **halfwords**, so the number of ordered swaps is half the count.

```text
for j = 0, 2, 4, ... while j < halfword_count:
    a = table[j]   >> 2
    b = table[j+1] >> 2
    swap(buf[a],   buf[b])
    swap(buf[a+1], buf[b+1])
```

| Complex M | Unpacked table | Halfwords | Swaps | Radices, least-significant first | Permutation cycles |
|---:|---|---:|---:|---|---:|
| 64 | `[0x1e124c,0x1e12bc)` | 56 | 28 | (8, 8) | 36 |
| 128 | `[0x1e0d3c,0x1e0edc)` | 208 | 104 | (2, 8, 8) | 24 |
| 256 | `[0x1e0edc,0x1e124c)` | 440 | 220 | (4, 8, 8) | 36 |

## Direction of the map

After replaying all swaps on the initial labels 0…M−1, call the label at destination i **P(i)**. The actual operation is `after[i] = before[P(i)]`. This is a **destination-to-source** map; interpreting P as the destination of source i instead would reverse it.

For the radices in the table, split i into digits from least significant to most significant. Read those same digits from left to right with the given radices in the recurrence below. The result equals P(i) at **every index** for all three tables.

```text
p = 0
for r in radices_least_significant_first:
    digit = i mod r
    i = floor(i / r)
    p = r*p + digit
return p
```

| Complex M | Source now at destination 1: P(1) | P(P(1)) | Same map is its own inverse? |
|---:|---:|---:|---|
| 64 | 8 | 1 | Yes, the two base-8 digits swap. |
| 128 | 64 | 4 | No. |
| 256 | 64 | 2 | No. |

To undo this sequence mathematically, use the same swaps in reverse order, or compute the destination-to-source digit map with the reversed radix tuple. Simply applying the same ordered table twice is not an inverse for 128 or 256. The fact that both the forward and complex inverse paths traverse the same stored shuffle in the same order does not contradict this: it is the reorder step of their shared complex-kernel arrangement, not the inverse of the forward shuffle in isolation. Even the self-inverse 64 case reverses **radix-8 digits**, not individual bits.

As a consistency check, each table uses exactly `M − cycle_count` transpositions for the permutation it realizes. That is a minimal number of pair swaps for these maps, a combinatorial property and not a timing or efficiency measurement.

The [offline checker](../analysis/verify_sensor_fft_permutation.py) tests both scalar words of every complex position, the full forward and reverse order, all mixed-radix indices and cycle lengths against the pinned image without running firmware. The tables and descriptors were previously typed; no new spans or roots are claimed.

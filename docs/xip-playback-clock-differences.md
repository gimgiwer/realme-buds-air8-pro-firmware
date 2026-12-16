# Two local clock differences feed different playback checks

English | [Русский](xip-playback-clock-differences.ru.md) · [Difference history](xip-playback-difference-history.md) · [Clock correction](playback-clock.md)

The local comparison computes **two** differences from the same pair of records. The first is retained for reporting. The second, not the first, becomes the current input to the playback history. A jump of 800 at this stage causes a diagnostic, not rejection. The later history filter also uses 800, but on a different expression.

## Which records are compared?

On the selected path the unsigned halfword count at `0x2010515c` advances by one. The remainder calculation at `0x0c126242..0x0c12624a` uses the **old** value. The divisor at `0x200cda44` starts at 25 and the local zero fallback is also 25. Thus old counts 0, 25 and 50 take the periodic branch, not the comparison below. The adjacent word at `0x200cda48` is the [separate holdoff count](init-data-map.md). Neither count measures elapsed time here.

For a nonzero remainder, the branch to `0x0c1263fa` requires nonzero bytes at +0x25 and matching halfwords at +0x22 in the two records. The call at `0x0c1263fe` passes A=`0x20105160` first and B=`0x2010518c` second to `0x0c125f20`. The caller clears both +0x25 bytes and the halfword at `0x201051ee` on return, then joins the history call. This is not a guarantee of a fresh result: the comparison helper has its own early returns. The arithmetic below starts on the admitted branch at `0x0c126034`.

## A 625-step difference with two outputs

The helper at `0x0c0acbb0..0x0c0acbee` takes one word and one signed halfword from each record. It writes an adjusted word and halfword through two output pointers, and returns a separate signed scalar. For fine values in 0..624 and ordinary signed differences and products that fit:

```text
coarse = word_A - word_B
fine = half_A - half_B
if fine >= 0:
    coarse -= 1
else:
    fine += 625
save(coarse, fine)
return trunc_toward_zero((625 * coarse + (625 - fine)) / 2)
```

The scalar simplifies to `trunc_toward_zero((625*(word_A-word_B) - (half_A-half_B))/2)`. This simplification does **not** give the stored pair. For equal input pairs the adjusted result is (−1, 0), while the scalar is zero. Before the final arithmetic shift, the code adds the sign bit of the combined result, so −3 gives −1, not −2. The checker enumerates all 390625 pairs of the stated fine values with varying small coarse differences. These are arithmetic fixtures, not a radio timing measurement.

| A (word, half) | B (word, half) | Stored pair, signed view | Returned value |
| --- | --- | --- | ---: |
| (10, 100) | (10, 100) | (−1, 0) | 0 |
| (10, 102) | (10, 99) | (−1, 3) | −1 |
| (10, 99) | (10, 102) | (0, 622) | 1 |
| (12, 101) | (10, 100) | (1, 1) | 624 |

## Only the second result can set the update flag here

The destination is D=`0x201051b8`. All offsets below are bytes. The paired calls reuse the same temporary output pointers but copy into different fields of D.

| Call | Word / halfword in A and B | Stored word / halfword / scalar in D |
| --- | --- | --- |
| `0x0c12608a` | +0x1a / +0x18 | +0x00 / +0x04 / +0x08 |
| `0x0c1260b4` | +0x1e / +0x16 | +0x0c / +0x10 / +0x14 |

Call the second scalar d. The comparison at `0x0c1260be..0x0c1260ca` checks `abs(d-old_d) >= 800`. Its diagnostic at `0x0c12610c..0x0c126116` returns to the **same store path**. The second triplet is stored before the branch on |d|. Up to and including 1500, the call at `0x0c126106` passes 2 to `0x0c1265b8`, which writes that word to sync state `0x20105558` plus 0x90. Above 1500 this path instead calls two other helpers. It does not make that store.

For old_d=410 and d=−410 the difference is 820, so the diagnostic runs and this local step still submits 2. If the [subsequent history](xip-playback-difference-history.md) is already primed with a mean magnitude of 410, its distance is **zero**. Conversely a small step from 1500 to 1501 does not meet the diagnostic threshold but no longer takes the store-of-2 branch. These checks do not establish which observations occur on hardware.

## Checked file spans

The walker starts the paired comparison from its direct call; it does not treat the whole surrounding task as code by proximity. The [checker](../analysis/verify_xip_playback_clock_differences.py) accounts for 152 bytes in 38 directly addressed words plus one 4-byte initializer:

- `[0x10e128,0x10e194)`: analysis state, local comparison operands and diagnostic arguments.
- `[0x10e480,0x10e498)` and `[0x10e4b0,0x10e4b4)`: visit divisor pointer, paired record addresses, counters and comparison diagnostics.
- `[0x10e5d8,0x10e5e0)`, `[0x10e5e8,0x10e5ec)` and `[0x10f1a4,0x10f1a8)`: synchronization state and handle pointers.
- `[0x2439c8,0x2439cc)`: stored divisor 25 in the initialized-data image.

**Reproduce:** `python3 -B analysis/verify_xip_playback_clock_differences.py unpacked.bin`. The test uses local image bytes and synthetic arithmetic only.

# Main XIP: capacitive sample snapshot and field order

English | [Русский](capsensor-sample-snapshot.ru.md) · [Capacitive sensing](capsensor.md) · [Calibration phases](capsensor-calibration-arithmetic.md) · [Classifier handoff](capsensor-wear-threshold-handoff.md)

In stock **1.1.0.90** the ordinary capacitive sampling helper prepares seven 36-byte records for the two local classifiers. Its reorder moves only the **ID byte and its associated sample word**, not the entire record. The helper also distinguishes the initial poll window from two required count confirmations. The findings describe static local data flow, not physical slot order or sampled device timing.

## Initial polling and required confirmation

The wrapper `0x0c10f9b8` passes the count from `0x0c10f924` (7) to `0x0c10f7a8`. The latter first checks a separate local readiness predicate. If it is zero, the early branch writes local status **1** at `0x0c10f874` without taking the normal snapshot-copy call. The [outer thread](capsensor-wear-threshold-handoff.md) owns the retry on returned 1; it is not part of this helper's initial poll window.

On the other path the helper compares the low seven bits of each count sample with the requested count. The first loop at `0x0c10f7ba..0x0c10f836` exits for a strictly greater value, or after **15 unsuccessful comparisons**, each with a one-tick wait request. Exhausting this window still proceeds to the confirmation block. Both separate comparisons at `0x0c10f7f0..0x0c10f7f2` and `0x0c10f808..0x0c10f80a` must be **strictly greater** than 7 on the ordinary call. Equality at either one takes the common status-2 return at `0x0c10f838..0x0c10f83e`; failing the first check skips the second. Passing both reaches the snapshot call `0x0c10f810` and writes outward status **3** at `0x0c10f820`. The optional first-pass state byte is separate from the outward status byte at `0x20103100`.

For example, on the ordinary polling path 15 initial samples equal to 7 followed by confirmations 8 and 8 still select status 3. Initial count 8 followed by confirmations 8 and 7 selects 2. These values illustrate branch conditions only; the count is not a measured elapsed tick count.

## Exact fields moved within each record

The fill loop at `0x0c10f69a..0x0c10f6a6` visits the seven records. Its local reader writes a low-three-bit identifier byte at offset **0** and a merged 20-bit sample value in a word at offset **16**. It does not declare the remaining bytes valid by association. At `0x0c10f6d6` the fill calls the sorter `0x0c10e938`. The sorter holds the current destination fixed while scanning later IDs. If a later unsigned ID is strictly smaller, the stores at `0x0c10e95e..0x0c10e96c` exchange exactly those **two fields** between the positions. The next destination starts after the inner scan.

The **other 31 bytes** of each record stay in their original positions in this sort. Even with the strict compare, ties are not guaranteed stable: input ID/value pairs `[2:A, 2:B, 1:C]` become `[1:C, 2:B, 2:A]`. This is a permutation of the ID/value pairs, not a way to infer an electrode map or to attach other record fields to a moved sample.

After the sort, `0x0c10f6e4..0x0c10f6f8` adds **`0x4cccc`** to each sample word at offset 16 with the same 36-byte stride. The 20-bit maximum `0xfffff` becomes `0x14cccb`; it is not reduced back to 20 bits. The identifier byte is unaffected by this add. This separates the postprocessed sample word from the unshifted merged value.

```text
for dst in 0..N-2:
    for src in dst+1..N-1:
        if id[src] < id[dst]:
            swap(id[dst], id[src])
            swap(sample_word[dst], sample_word[src])
for pos in 0..N-1:
    sample_word[pos] += 0x4cccc
```

## Deferred local calibration count

The fill writes internal phase bytes 4 and 5 at `0x0c10f692` and `0x0c10f6d2`; these are not the outward return codes above. After the field update, if the calibration-tracking byte is nonzero, `0x0c10f716..0x0c10f71e` loads **old** count, stores old+1, and selects the [calibration worker](capsensor-calibration-arithmetic.md) only for **old > 5**. With initial count zero and visits all taking that branch, old 5 stores 6 without selecting it; old 6 stores 7 and selects it. A clear tracking byte instead takes the separate ordinary path at `0x0c10f710`. This gate precedes the per-slot calibration phases and is not their visit counter or a universal delay.

## Checked file spans

**24 bytes** in three half-open spans: direct fill and deferred-calibration state pointers `[0x0f7774,0x0f7784)`, outward status pointer `[0x0f78e4,0x0f78e8)` and the separate first-pass flag pointer `[0x0f78ec,0x0f78f0)`. The neighboring configuration pointer is not part of these claims. No new code roots are claimed.

The [offline checker](../analysis/verify_capsensor_sample_snapshot.py) checks the pinned image and direct load, strict comparison and store witnesses, and replays the finite status, field-permutation and counter examples without executing firmware.

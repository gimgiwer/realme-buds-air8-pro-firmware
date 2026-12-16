# Main XIP: ordering selected local ear-scan EQ rows

English | [Русский](xip-ear-scan-local-row-ordering.ru.md) · [Earlier smoothing and sign gate](xip-ear-scan-spectrum-smoothing.md) · [Final local row limits](xip-ear-scan-local-eq-row-limits.md)

When the ordinary local ear-scan branch in stock **1.1.0.90** has more than six candidates, it ranks their finite magnitudes, materializes six rows, then orders those rows by bin. Both sorting helpers recover indices by scanning a copy of the input after sorting the values. **An equal value keeps the last matching original index**, so this is not a stable permutation of candidate records and can retain the same record more than once. This covers selected local numerical rows only, not their earlier generation or any measured output.

See also: [Ear scan: which runs become candidates](xip-ear-scan-local-run-candidates.md).

## First ordering: magnitude and the selected six rows

The count comparison at `0x0c094488` takes the ranked path only above six. At `0x0c0944a0..0x0c0944ae` the worker stores absolute binary32 magnitudes in a separate scratch array. Its call at `0x0c0944d8` reaches `0x0c093bbc`, whose first loop copies the original magnitude words elsewhere. It then sorts the working values descending, swapping neighbors only when the earlier one is strictly smaller (`0x0c093bfc..0x0c093c22`).

The index remap at `0x0c093c38..0x0c093c64` scans that original copy for every sorted value. Every equality writes the original index into the **current** output slot (`0x0c093c4e`), and the scan continues without removing a match or stopping on equality. So multiple equal sorted magnitudes each receive the same last matching index. The subsequent loop at `0x0c0944ea..0x0c094510` uses the first six such indices and retrieves signed gain-like words, their corresponding Q-like words and bin halfwords. The absolute-value sort does not itself overwrite the original signed gain. The six-slot stopping pointer is exactly twelve bytes after the first remap halfword.

## Second ordering: signed bins and backward output

The call at `0x0c094530` passes the six selected bin halfwords and an output remap to `0x0c093c70`. That helper saves the pre-sort halfwords, sorts signed bin values descending at `0x0c093cb6..0x0c093cce`, then rescans the original list at `0x0c093ce6..0x0c093d0c`. Again an equality rewrites the current output index and no early exit removes the last-match behavior. These are signed integers in the sort, not another floating-point magnitude operation.

After the cap at six, the two output-reading cursors start at offset +10 and move backward by two bytes after each halfword read (`0x0c09453c..0x0c094552`, `0x0c09457a`, `0x0c094594`). Thus this checked branch emits bin positions in **nondecreasing** order even though both helpers sort descending. The remap is read backward in lockstep to recover the matching selected gain and Q-like word. The [separate numeric limits](xip-ear-scan-local-eq-row-limits.md) run afterward.

```text
# The source values are supplied finite local records.
rank(v):
    ordered = sort_values_descending(v)
    indices = [last_original_index_equal_to(v, x) for x in ordered]
    return ordered, indices

_, magnitude_map = rank(abs(gain) for each supplied row)
selected = [original[i] for i in magnitude_map[0:6]]
bin_order, row_map = rank(bin for each row in selected)
for i in 5 .. 0 descending:
    emit_local_row(bin_order[i], selected[row_map[i]].gain, selected[row_map[i]].q)
```

## Synthetic ties and distinct values

Take seven local candidate bins [7,8,14,17,30,40,50] with signed gain words [0.5,−4,4,0.25,2,−1,3]. The two opposite signed gains with magnitude 4 produce a tie. The first six magnitude indices are [2,2,6,4,5,0]; the selected bins are [14,14,50,30,40,7]. After sorting those bins descending, the second helper’s zero-based remap is [2,4,3,1,1,5]. The reverse walk emits [7,14,14,30,40,50], with both bin-14 rows carrying the same original **positive 4** before the independent gain limit.

With otherwise identical candidates, changing +4 to +3.5 gives a distinct-magnitude control. The first six indices then become [1,2,6,4,5,0] and the emitted bins are [7,8,14,30,40,50], with no repeat. The checker fingerprints all six synthetic bin/gain/Q tuples for both examples. This demonstrates finite equal-value behavior in a local ranking routine, not how often ties occur in a live session.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x07bc6c,0x07bc70)` | Copy of unsorted floating-point magnitudes. |
| `[0x07bd14,0x07bd18)` | Copy of unsorted signed bins. |
| `[0x07c668,0x07c66c)` | Source of signed gain-like values for the absolute-magnitude calculation. |
| `[0x07c674,0x07c678)` | Original bin halfword source for the materialized rows. |
| `[0x07c688,0x07c698)` | Magnitude scratch and selected-bin/remap pointers. |
| `[0x07c6b0,0x07c6b8)` | Q-like source pointer and the six-index stop pointer. |

The [checker](../analysis/verify_xip_ear_scan_local_row_ordering.py) pins the stock image, the two sorts, both index rescans and both output cursors. It adds 40 pointer bytes and no roots. No firmware or devices were used for the synthetic examples.

```sh
python3 -B analysis/verify_xip_ear_scan_local_row_ordering.py unpacked.bin
```

# Which internal ANC changes fade down and back up?

English | [Русский](xip-anc-mode-transition-matrix.ru.md) · [Worker dispatch](xip-anc-mailbox-dispatch.md) · [Mode fields](xip-anc-mode-records.md) · [Fade and slot resets](xip-anc-fade-and-slot-reset.md) · [RTX configuration](rtos-threads.md)

For the 156 ordered changes between **different nonzero** row indices, stock 1.1.0.90 selects a down/up sequence in **56** and the incremental path in **100**. The deciding test is not the row's stored class or the number of enabled components. For instance, rows 6 and 7 share a class and presence mask, yet 6→8 is incremental and 7→8 uses both ramps.

See also: [ANC capture: local setup and result handler](xip-anc-local-capture-setup.md).

## Conditions and matrix

The model follows `0x0c0f8468` with valid row indices, the saved state byte at `0x200f6d41` equal to zero for current row 0 or one for a nonzero row, ordinary returns and no concurrent row changes. The current row byte at `0x200f6d42` is separate. Equality returns before the row-class reads. The helper at `0x0c0f843c` tests the saved byte for exactly one; `0x0c0f8450` instead uses the current row to obtain the presence mask.

At `0x0c0f8552` the two distinct nonzero rows go to `0x0c07465c`. For group A the code checks an unsigned index minus one against 9 and tests that bit in `0x25f`. This yields **1, 2, 3, 4, 5, 7, 10**. Group B consists of **8, 9, 11, 12**. Only A→B and B→A choose both ramps: 7 × 4 × 2 = 56. Rows 6 and 13 are in neither group.

Old row down the left, new row across the top. Labels A–D on the axes are hexadecimal indices 10–13, not the group names. The model enumerates all 196 input pairs, not observed device transitions or user-visible presets.

```text
   0 1 2 3 4 5 6 7 8 9 A B C D
 0 = U U U U U U U U U U U U U
 1 D = I I I I I I R R I R R I
 2 D I = I I I I I R R I R R I
 3 D I I = I I I I R R I R R I
 4 D I I I = I I I R R I R R I
 5 D I I I I = I I R R I R R I
 6 D I I I I I = I I I I I I I
 7 D I I I I I I = R R I R R I
 8 D R R R R R I R = I R I I I
 9 D R R R R R I R I = R I I I
 A D I I I I I I I R R = R R I
 B D R R R R R I R I I R = I I
 C D R R R R R I R I I R I = I
 D D I I I I I I I I I I I I =
```

| Code | Pairs | Gain path |
| --- | ---: | --- |
| = | 14 | Same row. Return the saved state. |
| U | 13 | Leave row 0. Compare rows with flag 0 and ramp up the new mask. |
| D | 13 | Enter row 0. Fade down the old mask and use a separate cleanup path at `0x0c0f83e0`. |
| R | 56 | Fade down the old mask, compare with flag 0, ramp up the new mask. |
| I | 100 | Compare with flag 1. No call to either full ramp on this path. |

Only 16 of the 100 incremental pairs make a whole-slot assignment inside the [comparison helper](xip-anc-fade-and-slot-reset.md): eight enter row 1 and set slot 0 (mask 1) to unity, eight leave it and set that slot to zero. No such assignment in the other 84 pairs does **not** mean the coefficient indices stay unchanged.

## Requested waits, not elapsed times

On paths D and R, two constant getters at `0x0c0f845c` and `0x0c0f8460` both return 200. The larger value plus 20 therefore gives **220**. On path U, a nonzero byte read through `0x0c0746f0` adds a preliminary request for **350** and calls the setter with zero; a later request for **600** precedes the upward ramp in either case. These numbers are separate from the per-step argument 390 sent to a different helper.

The requests go to `0x0c1ad004`. The normal service at `0x0c1acff0` passes the nonzero delay and state 19 to `0x0c1ae5c4`. When the scheduler admits the wait, `0x0c1ae50c` inserts the thread in a relative-delay list **after** existing equal deadlines. With deltas [100, 120, 400], adding 220 produces [100, 120, 0, 400]. These are thread-delay requests, not timer callback jobs. They do not measure the total transition time.

## Checked file spans

Seven new literal ranges occupy **32 bytes**: `[0x05c6ec,0x05c6f0)`, `[0x05c6f8,0x05c6fc)` for the optional wait byte; `[0x0e044c,0x0e0450)`, `[0x0e0458,0x0e045c)` for saved state and current row; `[0x195024,0x195028)`, `[0x1965bc,0x1965c4)`, `[0x1965d8,0x1965dc)` for the service and scheduler references.

**Reproduce:** `python3 -B analysis/verify_xip_anc_mode_transition_matrix.py unpacked.bin --matrix`. Host calculations only; no firmware execution.

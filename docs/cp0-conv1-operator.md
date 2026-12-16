# CP slot 0: CONV1 setup, row packing and arithmetic

English | [Русский](cp0-conv1-operator.ru.md) · [CP operator callbacks](cp0-code.md#four-enn-operator-constructors-and-their-run-callbacks) · [Register-all index](init-audio-state.md#operator-index) · [Related FC arithmetic](xip-fc-operator.md#packed-four-output-reduction)

The compiled CONV1 operator in **1.1.0.90** packs multiple inputs side by side within each row before its shared numeric call. CONV1 (ID `0x0002`) appears in the traced four-entry CP registration. DCNN1_X (ID `0x0003`) appears in the 18-entry register-all list and points to the same constructor; it is absent from that four-entry call. A shared implementation does not prove that either operator ran on a particular device.

See also: [CP0 activation calls and return values](cp0-activation-dispatch.md).

## Constructor and input agreement

The odd constructor pointer `0x00208b6d` is stored in both existing descriptors, at file `0x207304` and `0x2072f8`. At execution address `0x00208b6e` the constructor reads odd run pointer `0x00208d1d` from unpacked file `0x025d70`, then stores it to instance +`0x44`. Addresses in this page are for **CP slot 0** unless marked as file offsets.

For geometry record G at instance +`0x20`, the constructor requests a scratch result buffer at +`0x28` with `4 × G[+2] × G[+4]` bytes and alignment 16. The bracket offsets are halfwords. With more than two list entries, the constructor subtracts one (the output entry) and calls `0x00208ae8` to check the input views. Their row counts and signed fractional fields must match the first input’s. It sums the first shape halfwords, the row widths, and checks that the sum equals G[+0]. The concatenation buffer at +`0x24` is allocated for summed width × rows × the first type’s high byte. For two entries (one input and one output), this scratch pointer is zero.

The constructor checks the first input type `0x0200` and a layout word in `0x0100..0x0200`. It also compares the halfword at instance +`0x14` against 3 for selector 7 and 2 for the other selector cases. These checks do not prove that the numeric backend accepts the entire layout range. The validation compares the first type, not every input’s type.

## Row packing and numeric handoff

The run callback’s helper `0x00208c70` starts each input at its buffer base plus the sum of the two entry offsets scaled by the high byte of its type word. Each input advances by its own width in signed halfwords per row. The destination advances by the sum of all widths, with the column offset for an input equal to the sum of earlier widths. The copy call at `0x00208cea` requests `2 × input_width` bytes for each row, not a whole input at once.

```c
for (unsigned i = 0, col = 0; i < inputs; ++i) {
    for (unsigned row = 0; row < rows; ++row)
        copy_bytes(packed + row * total_width + col,
                   source[i] + row * width[i], 2 * width[i]);
    col += width[i];
}
```

Here all pointers are halfword pointers. For two inputs with rows `[[1,2],[3,4]]` and `[[7],[8]]`, this gives `[[1,2,7],[3,4,8]]`. The point is the row ordering, not a device sample or configuration. The single-input path instead uses the effective source address directly. The run can request separate zero fills before the numeric call if G[+0x0c] is nonzero; row packing itself does not account for those fills.

At `0x00208dce` the run calls backend `0x002015f0` with input address, coefficient and bias pointers, destination and a binary32 scale. With normal representable shifts it computes `1.0f / float(1u << (30 - input_frac - coefficient_frac))`. The six stack arguments in order are G[+8], G[+0] × G[+0x0a], G[+2], G[+4], layout and coefficient type. A zero selector passes the last list entry’s destination directly; a nonzero selector passes the temporary float buffer and later makes a separate callback. The callback’s implementation is outside this trace.

## Checked packed backend

The backend checks type `0x0200` and layout `0x010d`. For complete groups of four outputs and four input halfwords, the loop at `0x002016b2..0x00201722` loads eight input bytes and 32 coefficient bytes per tile. The two signed products from each `SMUAD` form one pair sum. `QADD` saturates the lane’s accumulator separately after each pair. The tail of the group at `0x00201724..0x00201796` converts each signed accumulator to binary32, applies the scale and adds its binary32 bias with `VFMA.F32`, and stores four floats. There is no signed-halfword conversion in those stores. The wrapper’s trace does not identify a live callback, acoustic result or shipped coefficient row.

For a nominal synthetic lane, pair sums 12 and −8 give integer accumulator 4. With both fractional fields 14, the scale is 1/4; a bias of 0.5 gives 1.5. This models one lane in a complete group, without assuming the packing of a particular shipped model.

## Byte evidence

| Half-open unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x01ea30, 0x01ea40)` | 16 | Numeric core zero and diagnostic pointers |
| `[0x025c84, 0x025c94)` | 16 | Input agreement diagnostic pointers and return word |
| `[0x025d70, 0x025d98)` | 40 | Run pointer, constructor diagnostics and return words |

Run `python3 -B analysis/verify_cp0_conv1_operator.py unpacked.bin` with Capstone 5. The checker verifies the pinned image, exact bindings, row-copy and arithmetic instructions and synthetic examples. It does not interpret model payloads or run firmware.

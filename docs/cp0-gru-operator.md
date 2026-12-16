# CP slot 0: the GRU row-state update

English | [Русский](cp0-gru-operator.ru.md) · [Slot-0 operator registration](cp0-code.md#four-enn-operator-constructors-and-their-run-callbacks) · [B_GRU directions](xip-bgru-operator.md)

The slot-0 `GRU` callback prepares two projection arrays for the whole block before it emits any results. It then updates a distinct float state slice for each row and writes signed halfwords. It uses the same local gate arithmetic as the compiled B_GRU, but not the same directional scheduling or feedback layout.

## Constructor and retained buffers

The entry at file `0x242534` in the traced four-descriptor CP registration points to the existing GRU descriptor at `0x20737c` (ID `0x000d`). Its constructor word at `0x207380` is `0x00209249`. At `0x0020924a` the constructor reads the run word `0x002092c1` from file `0x0263d4`, then stores it to instance +0x44 at `0x00209254`. The two code extents are `[0x00209248, 0x002092ac)` and `[0x002092c0, 0x00209460)`. Registration gives a possible runtime dispatch target; it does not prove which session selected it.

Let H and T be the unsigned halfwords at +2 and +4 of the configuration pointed to by instance +0x20. The constructor requests two buffers of 12 × H × T bytes and stores them at instance +0x24 and +0x28. It uses a separate allocation entry for 4 × H × T bytes and stores the result at +0x2c. All three calls pass alignment argument 16. The constructor checks the parameter-count halfword at +0x14 **after** these calls: it accepts exactly 4. Other values take the diagnostic branch and return `0x80000010`.

## Batched preparation versus in-loop feedback

The worker takes the first 20-byte view as input and the last as output. For either view it adds the two offset words, multiplies that sum by the high byte of the associated type halfword, and adds the buffer pointer. The two projection calls use these adjusted addresses. The first call at `0x00209390` reads the input view and prepares the array at instance +0x28. The second at `0x002093ae` passes the existing output view as its source and prepares the array at +0x24. Each projection is given T rows and an output row width of 3H. The projection calculations and source coefficients are outside this pass.

Both calls finish **before** the gate loop reads or replaces any output row. In particular, the second projection is not reevaluated on each newly emitted row. At the end of one iteration, the two projection cursors advance by 3H float words, the float state cursor by H words and the output cursor by H halfwords. There is no reverse pass or direction-interleaved output in this worker. In [B_GRU](xip-bgru-operator.md) the two loops instead pass the previous emitted halfword slice to the recurrent projection at each step and keep a separate H-element float hidden vector for the current direction.

## Local gate arithmetic

For each row, let I0/I1/I2 be the H-element slices from the input projection, and P0/P1/P2 those from the existing-output projection. The first two slices are added then passed to the local sigmoid lookup. The reset gate r multiplies P2 before I2 is added and the result goes through the tanh lookup. The update gate z weights the previous **float state of the same row**, not the previous row's newly updated state.

```c
// I and P are the three H-element projection slices for this row.
r = sigmoid_lut(f32(I0 + P0));
z = sigmoid_lut(f32(I1 + P1));
candidate = tanh_lut(f32(I2 + f32(r * P2)));
state[t] = fmaf(z, state[t], f32(f32(1.0f - z) * candidate));
out[t] = pack_s16(state[t], output_scale);
```

The hidden-state leaf at `0x00202978` separately computes the complement and its multiply, then fuses the old-state contribution. The final output call at `0x0020943a` reaches `0x00201b44`, which uses the scale `1 << (15 - out_frac)` for a representable nominal power of two. It applies the sign-dependent half-unit bias, truncates, and saturates to signed 16 bits. The stored float state is not replaced by this signed result.

For synthetic rows whose gates are r=z=0.5 and third values are P2=2 and I2=−1, both candidates are zero. With old states +0.25 and −0.25, the new state slices are +0.125 and −0.125. At scale 4 the outputs are +1 and −1. Chaining the first row's state into the second would not produce this second result. These are arithmetic examples rather than values read from a model.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0020924a..0x00209254`, `0x0020925e..0x002092aa` | Run pointer, allocation sizes and the exactly-four check. |
| `0x002092c4..0x0020934e`, `0x00209352..0x002093ae` | First and last view layouts, common row count and both batched projections. |
| `0x002093e0..0x00209418` | Addition, sigmoid, separate reset multiply and addition, and candidate tanh. |
| `0x0020941c..0x0020943a`, `0x00209442..0x00209452` | Gate blend, explicit output conversion and three independent cursor advances. |
| `0x00202a44..0x00202a50`, `0x00201c30..0x00201c54` | Separate complement multiply before fused state update, then signed output conversion. |

## Local literals

| Half-open unpacked range | Content |
| --- | --- |
| `[0x0263d4, 0x0263e8)` | Run pointer, constructor and allocation diagnostic operands, and count error word. |
| `[0x207370, 0x20737c)` | Constructor's diagnostic name `op_gru_init` and terminating NUL. |

These two ranges add 32 typed bytes and no walker roots. The descriptor, display name and shared helper data are already mapped. Run `python3 -B analysis/verify_cp0_gru_operator.py unpacked.bin` (Capstone 5). It only reads the pinned image and checks synthetic arithmetic without running firmware or reading model data.

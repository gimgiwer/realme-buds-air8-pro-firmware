# Main XIP: Multi-EQ profile transitions in the voice path

English | [Русский](xip-multi-eq-transitions.ru.md) · [Stock profile records](ram1-voice-dsp.md) · [Existing Multi-EQ literals](xip-peripheral-literals.md) · [Separate playback hardware EQ](eq-coefficients.md)

Firmware **1.1.0.90** has two distinct blends in the voice Multi-EQ: a slow A/B mix inside selector 2, and a previous-to-current selector transition outside it. The outer transition performs two renders for **102 enabled callbacks** after a selector change that is not interrupted. That is a count of callbacks, not elapsed time or evidence of behavior on a device.

## Installed methods and local state

The module descriptor starts at unpacked offset `0x206ed8`: method-table pointer `0x2c21ecc0` and module ID `0x010b00`. File offset `0x206cc0` contains the already documented three Thumb pointers `0x0c106f19` (constructor), `0x0c107005` (process) and `0x0c107155` (setter). The constructor reads the table at `0x0c106f56` and installs it at `0x0c106f60`. It checks input/output counts for equality and accepts local format tags `0x0200` and `0x0403`. Its four work buffers at `+0x28`, `+0x2c`, `+0x30`, `+0x34` each reserve four bytes per configured sample; the halfword path uses two bytes per sample inside those buffers.

The stock preset tuple at `0x00a3a0` matches this ID and passes **568 bytes**. The setter at `0x0c107154` checks that exact size, consumes the first two enable words, initializes the inner weight to 0.5 and sets both outer selectors to the same current selection. It clears the outer remaining count at `0x0c10719c`. The four profile builders are already traced in the [stock profile report](ram1-voice-dsp.md#actual-multi-eq-settings); filter capacity eight is not the number of enabled sections. The two blends are local software operations, not the 40-slot playback hardware coefficient path.

## The outer selector transition

When the module is disabled, `0x0c107012..0x0c10701e` calls the local copy helper instead. Otherwise the ordered tests at `0x0c107028..0x0c10703a` and `0x0c107074` choose the following internal selector. Both inputs are shared-state bytes; the binary mapping does not identify their physical meaning.

| Shared `+0x5e` | Shared `+0x5d` | Selector | Render in `0x0c106db8` |
| --- | --- | ---: | --- |
| Nonzero | Either | 0 | D |
| Zero | Nonzero | 1 | C |
| Zero | Zero | 2 | B if the second enable word is clear; otherwise inner A/B mix |

On change, `0x0c107040..0x0c107052` saves the former current selector at state `+0x3d`, the new one at `+0x3c`, loads the remaining count at `+0x40` from the default span **100** at `+0x48`, and sets a hold count of **2** at `+0x44`. While remaining is nonzero, `0x0c107086` renders the previous selector into the `+0x30` buffer, then `0x0c107098` renders the current selector into the `+0x34` buffer from the same input. It renders both even when the previous-selector coefficient is 1. The table counts the callback in which the change is detected as callback 1.

| Callback | Previous-selector coefficient | Counters after that callback (hold, remaining) |
| --- | --- | --- |
| 1 | 1 | (1, 100) |
| 2 | 1 | (0, 100) |
| 3 | 1 | (0, 99) |
| 4–102 | 0.99 down to 0.01, one division `remaining / 100` per callback before decrement | (0, 98) down to (0, 0) |
| 103 onward | Current render only | No outer blend |

The hold branch at `0x0c10709c..0x0c1070a8` does not decrement remaining. The division branch at `0x0c1070cc..0x0c1070e4` uses the former count as the numerator. A new selector encountered mid-transition restarts from the old **current selector**, not from the preceding blended output. The inner weight instead comes from `+0x38`: the helper snapshots it at `0x0c106e0a`, stores a smoothed value at `0x0c106e40` and blends that render with the snapshot. An outer transition involving selector 2 can therefore evaluate the inner blend too; it does not use a single combined weight.

## Sample representation at the transition output

The 32-bit floating route loads previous and current from separate buffers and writes `fmaf(previous, w, f32(current × f32(1−w)))`, with the current product separately rounded before the fused add (`0x0c10713c..0x0c10714c`). The output metadata halfword at descriptor `+0x12` is set to zero on that route.

For format `0x0200`, the worker first selects the minimum of the two returned metadata words and publishes it as the output halfword (`0x0c1070e8..0x0c1070f4`). It subtracts that minimum from each metadata word, arithmetic-shifts the corresponding sign-extended samples by those differences, then applies the same binary32 blend. It truncates the result toward zero and stores the low halfword (`0x0c107106..0x0c107134`); there is no separate saturation in this loop. This is a relative alignment rule, not a physical amplitude unit for the metadata.

For example, previous sample −13 with metadata 5 and current sample +3 with metadata 3 align to −4 and +3 at the common metadata value 3. With previous weight 0.75 the binary32 result is −2.25, stored as −2. These are synthetic inputs, not a recording or a modeled listening response.

## Literal and registration evidence

This pass types the **eight-byte descriptor prefix** `[0x206ed8,0x206ee0)` by matching the module ID, installed table and preset tuple. The remainder of the record and neighboring method tables are not classified here. The three rooted method addresses are `0x0c106f18`, `0x0c107004` and `0x0c107154`; the direct process edge reaches the renderer at `0x0c106db8`. That is static reachability, not a claim that any given call takes the transition.

**Reproduce:** `python3 -B analysis/verify_xip_multi_eq_transitions.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_multi_eq_transitions.py) pins the stock image and witnesses, verifies the full synthetic transition and sample examples, and does not execute firmware.

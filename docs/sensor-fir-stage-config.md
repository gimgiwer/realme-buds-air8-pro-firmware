# Sensor FIR: stage record, frame-count transitions and calibration inputs

[Русский](sensor-fir-stage-config.ru.md) · [Adaptive FIR updates](sensor-fir.md#stage-numbers-have-names) · [Capture and mode-class selection](sensor-callbacks.md)

In stock 1.1.0.90, sensor segment 2 stores a FIR control record and a table of ten diagnostic names. The image's initial bytes, the limits installed by the constructor and the result of a frame visit are different things. All observations are static. Stage numbers, input mode classes and low-byte DSP results are separate values; none is a consumer mode list or a measured time.

See also: [FIR controller snapshots and diagnostic cadence](sensor-fir-controller-snapshot.md).

See also: [Sensor FIR: calibration gain and repeated target updates](sensor-fir-calibrated-gain-replay.md).

## Stored record and setup

Let B be `0x20306a18` (file `0x1e7578`). The table below lists exact, directly used fields; all their bytes are **zero in the image**. The initialization block at `0x0054a098..0x0054a0c6` writes working values before frame processing. In particular it clears the two stage bytes together, clears the visit counter and the mask, and installs **133, 80, 133, 6, 1** in the five consecutive limit words starting at B+0x0c.

| B offsets | Width | Ordinary role |
| --- | ---: | --- |
| +0 | 4 | FIR object pointer saved at `0x0054a0a4` and read by the mode-selection routine at `0x00549e8e`. |
| +4, +5 | 1 each | Previous logged stage and current stage, read independently at `0x004c086e` and `0x004c082a`. |
| +8..+0x1f | 24 | Visit counter plus five separate 32-bit comparison limits. |
| +0x24 | 1 | Input mode byte from the local setup handler at `0x0054a200`; class is the +0x18 word of the selected 28-byte record, not the byte itself. |
| +0x28..+0x37 | 16 | Pending mask and three adjacent calibration words copied during setup and the local update. |
| +0x3c, +0x40 | 4 each | Target scalar for pending bit 7 and exact-one condition for an extra class lookup in stage 8. |

The nearby B+0x20 word receives 40 in setup, but this pass does not assign a downstream role to it. The separate bytes at B+0x38 are not included. Other unlisted offsets are not inferred from alignment or zero contents.

## Which count and which stage the worker sees

The wrapper at `0x004c07b8` calls the pending-mask consumer at `0x004c07d4` before invoking the FIR worker at `0x004c0824`. After the pending bits have been applied, the worker gets the current byte from B+5. The wrapper increments B+8 **after** it returns, then uses the incremented count for the comparisons below. A transition in the table clears the counter. When previous and current differ, `0x004c0874..0x004c088c` reads both names from a pointer table and updates the previous byte to the current one. It logs the final stage for that visit, not each intermediate choice.

| Current stage at the worker call | Local predicate after return | Next stage |
| --- | --- | --- |
| 0 | Always in the ordinary stage-0 branch. | 1 |
| 1 | Count equals 15; mode class from `0x0054a8ac` is compared with 2. | 2 for class 2, otherwise 8. |
| 2 | Count equals B+0x0c; the separate comparison with 66 is not the stage-change predicate. | 3 |
| 3 | Count equals B+0x10. | 4 |
| 4 | The low byte of the worker result equals 2 **or** the count equals B+0x14. | 5 for class 2, otherwise 8. |
| 5 | Count equals B+0x18. | 6 |
| 6 | Count equals B+0x1c. | 7 |
| 7, 8, 9 | No threshold-driven stage change in this wrapper. Stage 8 can make the extra lookup when B+0x40 equals 1. | Unchanged by these comparisons. |

For stage 4, both class-2 exits set stage 5, but only the **count-equality path with worker result byte not equal to 2** calls the separate mode chooser at `0x00549e84` before clearing the count. The immediate result-byte branch at `0x004c09bc` does not. This distinguishes the filter's current-byte return from the mode chooser's output.

Synthetic example: starting in stage 5 with count 5 and no pending bits, the worker sees stage 5. The count becomes 6 and the wrapper switches to stage 6 with count 0. On the next such visit, the worker sees 6, the incremented count reaches 1 and the wrapper switches to 7. If pending bits 3 and 4 are both set before a visit, the ascending scan at `0x004c0704..0x004c0740` first chooses stage 5 and then 8; the worker sees 8 with the counter reset, not both stages. This example does not identify a live schedule or an installed filter bank.

## Two different calibration updates

The branch for bit 6 reads B+0x2c as a three-word object at `0x004c074a` and passes it to `0x004c66d4`. That helper copies all three words to FIR context +0x960. For positive finite inputs it uses the **second and third** words as binary32 amplitudes: each is divided by 512, passed through the base-10 logarithm approximation and multiplied by 20. The destinations at context +0x7c and +0x78 are separate filter objects. The local scaler `0x004c6b6c` multiplies each object's first three coefficients by the base-10 exponential approximation of 0.05 times that logarithmic quantity. The remaining two coefficients of that row are not written here. The first calibration word instead has a demonstrated use in the [mode chooser](sensor-callbacks.md#from-the-transfer-function-to-a-mode-recommendation).

Bit 7 reads B+0x3c at `0x004c072a`. The gain helper reached through `0x004c1dfc` and `0x004c6bac` subtracts the filter's previously saved target at object +0x0c before multiplying by 0.05 and applying the same exponential approximation. It scales that object's first three coefficient words, then stores the **new** target at `0x004c6bf6`. Thus this input is a target, not a repeatedly applied absolute multiplier. For illustration, a target increase of 6 contributes a factor near 10^0.3, while repeating the same target supplies zero difference. These are local coefficient operations, not claims about the generated acoustic gain. The file-initialized zeros do not show that the logarithm branch runs on those values.

## Checked file spans

The ten names below are their exact NUL-terminated ranges, not whole padded slots or ten independent active paths.

| Index | Stored name | Half-open range |
| ---: | --- | --- |
| 0 | IDLE | `[0x1e5ab8,0x1e5abd)` |
| 1 | SKIP | `[0x1e5ac0,0x1e5ac5)` |
| 2 | PNC | `[0x1e5ac8,0x1e5acc)` |
| 3 | WAITING ANC ON | `[0x1e5acc,0x1e5adb)` |
| 4 | ANC | `[0x1e5adc,0x1e5ae0)` |
| 5 | WAITING ADAPTIVE ANC ON | `[0x1e5ae0,0x1e5af8)` |
| 6 | ADAPTIVE IIR | `[0x1e5af8,0x1e5b05)` |
| 7 | ADAPTIVE ANC | `[0x1e5b08,0x1e5b15)` |
| 8 | NORMAL ANC | `[0x1e5b18,0x1e5b23)` |
| 9 | WAITING ANC OFF | `[0x1e5b24,0x1e5b34)` |

| Other half-open unpacked range | Verified component |
| --- | --- |
| `[0x1e5d44,0x1e5d6c)` | Ten pointers in diagnostic index order, loaded through `0x203051e4`. |
| `[0x1e7578,0x1e757e)` | Object pointer and two stage bytes. |
| `[0x1e7580,0x1e7598)` | Visit counter and five limit words. |
| `[0x1e759c,0x1e759d)` | Exact input mode byte. |
| `[0x1e75a0,0x1e75b0)` | Pending mask and three calibration words. |
| `[0x1e75b4,0x1e75bc)` | Bit-7 target and stage-8 lookup gate. |

These 16 spans add **205 documented bytes** in sensor segment 2. There are no new code entry roots. Run `python3 -B analysis/verify_sensor_fir_stage_config.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_sensor_fir_stage_config.py) pins the stock image, checks the exact stored spans and instruction witnesses, and runs an ordinary synthetic stage sequence without executing firmware.

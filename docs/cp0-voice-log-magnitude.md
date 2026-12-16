# CP0 voice: four-column log-magnitude rows

English | [Русский](cp0-voice-log-magnitude.ru.md) · [Local logarithm helper](ram2-pcm-log-exp.md) · [Separate scalar and phase output](cp0-complex-phase-restoration.md)

Stock **1.1.0.90** CP slot 0 prepares 256 local rows of log magnitudes. The first 48 rows use four complex inputs. The following 208 have the same four-word layout but use a fixed value in the third column instead of reading that complex input. This report stops at the local row writes, without loading model contents, assigning microphones to these operands or claiming a device observation.

## Pair arithmetic and column order

The call at `0x002072a8` enters `0x002058b4`. Two complex inputs arrive in r2 and r3; two more arrive at stack offsets +0 and +4 at entry. After the prologue, those stacked pointers are read at +`0x58` and +`0x5c`. The output row base comes from context +`0x10` at `0x002058d2`. These are logical argument locations, not labels for physical microphones.

Each calculated column reads eight bytes as real and imaginary binary32 components. It rounds the imaginary square separately and fuses the real square with that result, takes the square root through `0x002081d8`, then **adds** the binary32 epsilon `0x358637bd` (about 1e−6) before the logarithm call through `0x002081d0`. It does not clamp the magnitude with a maximum operation. The first instance of this sequence is visible at `0x00205902..0x00205924` and `0x00205954..0x00205960`; the high-bin loop repeats it at `0x002059ce..0x00205a2c`.

```text
power = fma32(re, re, b32(im * im))
magnitude = sqrt32(power)
log_argument = b32(magnitude + epsilon)
column = local_ln(log_argument)
```

Here `b32` and `sqrt32` round their results to binary32; `fma32` rounds the combined multiply and add once. A zero pair therefore supplies epsilon to the logarithm rather than zero. The low loop calculates the fourth column before the third but stores them at different offsets, so the memory order is not the call order.

| Row word offset | Bins 1–48 | Bins 49–256 |
| --- | --- | --- |
| +0 | Log magnitude of the original r2 pair | Same input role |
| +4 | Log magnitude of the original r3 pair | Same input role |
| +8 | Log magnitude of the first stacked input pair | Raw constant `0xc15d0c55` |
| +`0x0c` | Log magnitude of the second stacked input pair | Same input role |

The constant is approximately **−13.81551075**. It matches the binary32-rounded host reference of `ln(epsilon)`, but the high loop loads a **stored word** at `0x002059bc` and writes it at `0x00205a4e`; it does not calculate the third column by invoking the logarithm on a fourth pair.

## Where the split occurs

The first loop reads the first input's pair at +8 and advances its cursor until it has moved by `0x180` bytes (`0x002058f0/0x0020591e/0x0020599e`), giving **48** rows for bins 1–48. The next loop begins reading that input at +`0x188`, bin 49, and advances a counter through `0x680` bytes (`0x002059c4..0x002059ea`). It writes **208** rows, starting at output +`0x300`, and increments by `0x10` per row. The total row write footprint is **4,096 bytes**. This **48+208** split precedes the distinct **95+161** split in the optional complex output, and neither split changes the other.

For a synthetic low row with source pairs **(3,4), (0,2), (1,0), (5,12)** in that order, the exact positive arguments passed to the logarithms are **`0x40a00002`**, **`0x40000004`**, **`0x3f800008`** and **`0x41500001`**. For the same numerical inputs in the high range, the third column is the fixed word instead. These are host computations for the arithmetic before the logarithm, not a model result.

## Checked file span

The half-open unpacked range `[0x022d3c,0x022d44)` adds **8 typed bytes**: epsilon read at `0x002058d8` and `0x002059b8`, followed by the separate high-row word read at `0x002059bc`. The row loops were already covered by the static walk; there are no new roots. The [read-only checker](../analysis/verify_cp0_voice_log_magnitude.py) verifies the literal references, column stores, loop geometry and host examples on the pinned stock image.

```sh
python3 analysis/verify_cp0_voice_log_magnitude.py unpacked.bin
```

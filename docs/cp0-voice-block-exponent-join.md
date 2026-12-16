# Voice DSP: one block exponent, two local interpretations

English | [Русский](cp0-voice-block-exponent-join.ru.md) · [Input plugin](xip-input-plugin-process.md) · [Scene analysis](xip-voice-scene-analysis.md) · [Format conversion](xip-voice-format-conversion.md) · [RMS workers](cp0-audio-utilities.md)

The local signed-16 input plugin can shift a block and write the shift as a signed halfword. In the checked voice graph, two later consumers read the **same halfword** for logical lane C, stream 0 in domain 0. Scene RMS uses it to undo the scale in sample-count units. Mono widening uses it to undo the scale and normalize by another 32,768 before the first STFT input. This is a local representation, not a physical microphone assignment or evidence that a specific filter gain is active.

## Follow one descriptor

The stock boundary order is `[0x0001, 0x0002, 0x0000, 0x0101, 0x0200]`. XIP builds the input plugin's two lists from the boundary descriptors at `0x0c107d76..0x0c107dba`, then passes the setup to the constructor through `0x0c107ddc`. When the per-frame preparer copies its input views, it passes matching **graph** descriptors in the second half of the vector at `0x0c107a1c..0x0c107a24`. The input plugin's constructor places keys `0x0200..0x0202` in its second filter group at `0x0c10826e..0x0c10827e`. With this order only the separate reference matches. The four near lanes are first, so C takes the first filter-group call and exponent store at `0x0c10810a` and `0x0c108114`, not the second group's store at `0x0c108134`.

The scene row at file offset `0x2070ac`, converter input row at `0x207048` and the third boundary row at `0x2070d8` have the same key and local format `0x0200`. Binding by key uses the same descriptor; it is not a copy of the metadata. On the scene's signed-16 RMS path, `0x0c1072a2` reads the signed exponent at descriptor `+0x12` before the call at `0x0c1072a8`. The converter passes the descriptor beginning at `+0x08` at `0x0c105952` and reads its signed halfword `+0x0a` at `0x0c105c08`, again the original `+0x12`. It writes the resulting float block to stream `0x2300`, domain 0, and zeros the **output** exponent at `0x0c105c4c`. This is the first analysis input in the [checked graph](xip-voice-stft-analysis-module.md).

## What the two scales undo

In the block-scaling helper, binary32 gain and signed half-unit bias precede integer truncation. For each integer q the bit mask at `0x0c10689a..0x0c1068a6` uses **q if nonnegative, bitwise-not q otherwise**. This is not a peak absolute-value calculation. The shared exponent e then chooses a left shift or arithmetic right shift for the entire block, followed by signed-16 saturation. The formulas below describe the ordinary finite fixture:

```c
e = mask ? max(13 - floor_log2(mask), -10) : 0;
s16 = sat16(e >= 0 ? lsl(q, e) : asr(q, -e));
normalized = RN(s16 * RN(1.0f / (1 << (e + 15))));
scene_rms = RN(sqrt_RN(RN(RN(sum_i64(s16 * s16)) / count)) * 2^(-e));
```

A left shift that does not saturate can be fully undone. A right shift has already discarded low bits, and widening cannot restore them. The right shift rounds negative odd integers downward too: q=−8,193 stored with e=−1 becomes −4,097, and the recovered count is −8,194.

For the nominal even hop count of 240, the scene helper accumulates signed squares in exact integer pairs at `0x00208006..0x00208026`, rounds the resulting integer to binary32 before division, then applies the exponent scale **after** the square root at `0x00208054..0x0020805c`. A separate comparison computed on the normalized float block uses the other RMS worker's stepwise fused square sum at `0x00208094..0x0020809e`. Multiplying that result back by 32,768 gives the same mathematical units, not necessarily the same binary32 word. The graph does not run that second worker just because the test compares them.

## Three deterministic host blocks

The inputs are synthetic section outputs with explicit gains. They do not reconstruct any active filter. The checker compares all 240 normalized words and both arithmetic paths. A “changed count” compares `32768 × normalized` with q, after the signed gain/half-unit/truncation step.

| Fixture | e | Changed counts / 240 | Scene RMS word | Float comparison × 32768 word |
|---|---:|---:|---|---|
| Repeat (6, −10), gain 1/2 | +11 | 0 | `0x4083f07b` | `0x4083f07b` |
| Repeat (28001, −28000, 8193, −8193), gain 1 | −1 | 180 | `0x46a12a57` | `0x46a12a51` |
| `(97*k) % 20111 − 9988`, gain 7/8 | 0 | 0 | `0x45aaacfb` | `0x45aaacfc` |

The last comparison differs by one binary32 step even when every count survives. That difference is due to the two summation paths, not a block gain change. The signed-64-to-binary32 helper reaches one new walk root from the direct call at `0x00208028` (file `0x025150`) to `0x002bc2d0`. Its zero and rounded return paths cover exactly **124 instruction-candidate bytes** at `[0x00dd58,0x00ddd4)` in Main RAM2, without adding any data ranges.

### Reproduce

```sh
python3 -B analysis/verify_cp0_voice_block_exponent_join.py unpacked.bin
```

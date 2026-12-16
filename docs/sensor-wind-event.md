# Sensor hub: event analysis and wind detection

English | [Русский](sensor-wind-event.ru.md) · [DSP entry points](sensor-dsp.md)

For the call at `0x0054a05a` in **1.1.0.90**, the event path takes **240 samples at 32 kHz**, converts them to **120 at 16 kHz**, and uses a **256-point analysis window with 129 spectral bins**. The first two blocks both represent 7.5 ms of samples. That does not measure processing latency. The wind detector makes a separate decision over a history of 100 raw classifications, not 100 audio samples.

The addresses below refer to the sensor Thumb instruction view or resident data. File offsets refer to the unpacked image. Names in the first table occur in diagnostic strings. Descriptions of other helpers and field names are interpretations of code, not recovered source symbols.

See also: [Sensor segment 5 data](sensor5-data.md).

See also: [Sensor wind metric smoothing](sensor-wind-metric-smoothing.md).

See also: [Wind status during a pending transition](sensor-wind-pending-transitions.md).

## Two additional named entries

| Name | Entry | File offset | Direct call | Diagnostic reference |
| --- | ---: | ---: | ---: | --- |
| `event_detection_create` | `0x004c87cc` | `0x1effd8` | `0x0054a05a` | `ADR` at `0x004c87e8` → `0x004c8b9c` (file `0x1f03a8`). The format at `0x004c8b68` names the first two arguments `sample_rate_in` and `frame_size`. |
| `wind_identify_reset` | `0x004cce4c` | `0x1f4658` | `0x004c8fe0` | `MOVW/MOVT` at `0x004cce52/0x004cce60` → `0x202e0c17` (file `0x1fae43`). |

## From input to spectrum

**Rate and frame size.** The constructor requests one `0xfc`-byte event context (`E`). It saves the caller's 32,000 and 240 at `E+0x0c/0x10`, and 16,000 and 120 at `E+0x14/0x18`. At `0x004c884a`, equal rates skip conversion. Otherwise four slots are prepared: resampler pointers at `E+0x20..0x2c`, output pointers at `E+0x30..0x3c`. Four slots do not prove four active microphones.

1. For 32,000 → 16,000, the ratio selector `0x00557780` divides the rates and checks the remainder. The first byte at `0x00557810` maps the exact ratio 2 to mode 4. The diagnostic at `0x005577ec` names the selector `iir_resample_choose_mode`.
2. The constructor at `0x005575ac` receives 240, 32 bits, one channel and mode 4. Its `TBB` at `0x005575e8` selects `0x00557664`. It stores factor 2, a processing context and the Thumb pointer `0x004d27f9` at offsets `+0x10/0x14/0x18`.
3. With conversion enabled, `event_detection_process` uses three input groups (pointer/count pairs at `+0/4`, `+8/0xc`, `+0x10/0x14`). Their loops call the same adapter `0x004d2b44` at `0x004c98a0/0x004c98d4/0x004c9908`. The adapter passes the processing context in `r0`, keeps `r1..r3` and stacks the bit depth, channel count and factor. The 32-bit branch at `0x004d28fc` calls `0x0054b0ec`, then copies a group and advances the source by factor × channel count. For the selected configuration it takes every second word.

**Window.** At `0x004c881e`, helper `0x0054f070` rounds 120 up to the next power of two, 128. The shift, addition and multiple store at `0x004c8822..0x004c882c` give `E+0x40 = 256`, `E+0x44 = 129` and `E+0x48 = 0`. The last is a counter. The window selector `0x004d1d2c` takes the (256, 120) branch to `0x004d1e10`, returning `0x202e1044` (file `0x1fb270`) and shift 0.

All 129 stored signed 16-bit coefficients match the following expression exactly. This is a reconstruction of the values, not evidence of how the table was generated.

```text
i = 0..128
q[i] = min(32767, round(32768 * sin(pi * clamp(i - 16, 0, 104) / 208)))
w[i] = q[i] / 32768
w[i] = w[256-i] for i = 129..255
```

The conversion and mirror loop is at `0x004c8948..0x004c898a`. The allocator sites at `0x004c8a5a..0x004c8aea` set up three groups of pointers, starting at `E+0x60`, `E+0x6c` and `E+0x78`. Each holds buffers for 136 retained words (256 − 120), 256 transformed values and 129 powers.

**Dispatch and power calculation.** After optional conversion, the signed comparison against 69 at `0x004c991e` or `0x004c9972` skips the analysis while incrementing the counter. From zero, calls 1–70 skip it; call 71 reaches `0x004c9980 → 0x004c8cac` if nothing resets the counter. The dispatcher skips null inputs. Each group uses the sequence `0x0054eb04 → 0x00542218 → 0x0054f26c`. The first joins retained and new data, applies window coefficients and calls `0x004cda28` at `0x0054edde`. The last is called at `0x004c8d38/0x004c8db8/0x004c8e38` with 128. Its endpoint and pair arithmetic identifies a packed real-spectrum layout:

```text
power[0]   = x[0]²
power[k]   = x[2k-1]² + x[2k]²     for k = 1..127
power[128] = x[255]²
```

The later helper `0x004cb61c` is only six bytes: `VLDR s0,[r0,#0x24]; BX lr`. At `0x004c9afe` it reads from the object pointed to by `E+0xe8+4*i`. The caller writes that float at byte offset `0x0c+4*i` in its fifth argument. This does not identify its units.

## Wind metric and decision

The dispatcher enters the wind path when byte `+4` of the object at `E+0xc8` is 1. If its byte `+0x18` is also 1, it resets the detector first. The call at `0x004c8ffe` passes the wind context `W` from `E+0xa4`, the first and third spectrum/power pairs, and pointers for status (`E+0xa8`) and the floating-point indicator (`E+0xac`). The firmware does not label these pairs as particular physical microphones here.

The constructor requests one `0xb0`-byte context, stores its configuration pointer at `W+0xac` and sizes 256 and 129 at `W+0x84/0x88`. Six arrays of 129 four-byte elements are referenced at `W+0x8c..0xa0`. The first two hold cross-products. For paired components `(a,b)` and `(c,d)`, the code at `0x004cd054..0x004cd09e` computes `ac+bd` and `bc-ad`. The remaining four arrays smooth the two powers and the two cross-product components.

Starting at bin 3, the loop at `0x004cd344..0x004cd42a` updates each smoothed quantity as `0.75 * old + 0.25 * current`. With smoothed powers `P,Q` and cross components `R,I`, it accumulates `sqrt((R²+I²)/(P*Q+1e-7))`. The bin count depends on configuration. After averaging, energy-dependent comparisons adjust the value. On the update path (`W+0x7c == 1`), `0x004cd5ce..0x004cd5e6` stores approximately `0.99 * previous + 0.01 * selected` at `W+0x70` and to the caller. The coefficients are binary32 words `0x3f7d70a4` and `0x3c23d700`. The indicator is not a calibrated wind speed.

### Raw state, vote, reported status

The caller loads a pointer table at `0x20306aa0` (file `0x1e7600`) for the diagnostic `WIND STATUS: switch from %s to %s`. Its first eight entries give the suffixes of `WIND_STATUS_`:

| Code | Suffix | Code | Suffix |
| ---: | --- | ---: | --- |
| 0 | `INVALID` | 1 | `NONE` |
| 2 | `SMALL_TO_NONE` | 3 | `SMALL` |
| 4 | `NORMAL_TO_SMALL` | 5 | `NORMAL` |
| 6 | `STRONG_TO_NORMAL` | 7 | `STRONG` |

1. **Raw state.** Reset clears the 100-byte history and writes bytes `01 01 01 00` at `W+0x68..0x6b`. The first `TBB` at `0x004cd600` checks `(unsigned)(previous - 1) <= 6`. Only 1, 3, 5 and 7 have dedicated branches. For finite indicator `v`, let `T14`, `T1c`, `T18` denote floats at the corresponding hexadecimal configuration offsets. The tests for 1→3, 3→5 and 5→7 use `v < T - 0.035` respectively. The reverse steps use `v > T + 0.035`. The state is retained between thresholds. The candidate byte is at `+0x69`; it is copied to `+0x68` at `0x004cd866`.
2. **Vote.** At `0x004cd6fa`, the overlap-safe move `0x00554ad6` shifts 99 bytes from `W+4` to `W+5`. The candidate goes into `W+4`. Ten iterations of ten comparisons per class count codes 7, 5 and 3. If their **combined** count is at least 34 (`CMP #34; BLT` at `0x004cd800`), the most frequent of the three wins, ties favoring 7 over 5 over 3. Thus 12/11/11 votes suffice for a winner. Below 34, the result at `+0x6a` changes to 1 only when the unsigned counter at `+0x6c` reaches the threshold at configuration `+8`. The counter increments on 1 and clears after the test for other candidates.
3. **Report.** The code compares the vote against `W+0x80`. With no transition pending, lower/higher targets must pass unsigned elapsed-count thresholds (`>=`, configuration `+0x3c/+0x44`). When the transition starts, it writes an even intermediate code to the output byte, saves the odd target at `W+0x6b` and copies the vote into `W+0x80`. It checks for completion in the same visit, so a zero duration may overwrite that intermediate before return. Completion compares for **equality** with `+0x40/+0x48` and checks masks `0x2a/0xa8` respectively. For example, both 1→3 and 3→1 can emit 2 first despite its directional name. The code counts updates, not documented milliseconds.
4. **Caller.** On return 1, `0x004c9006..0x004c903c` writes 1, halfword `0x10` and the status byte at offsets `0/+0x10/+0x30` of the event routine's fourth argument. A *second* bounded `TBB` at `0x004c904a` maps codes 1–7 to configuration words `+0x20..0x38` and copies the selected word to output `+0x18`. This is an internal handoff, not a Bluetooth packet definition.

## Check the evidence

```sh
python3 analysis/verify_sensor_wind_event.py unpacked.bin
```

The verifier checks the image digest, selected instruction operands and call targets, both diagnostic references, the window model, status names, caller dispatch and vote-loop shape. It does not execute the firmware or prove active settings, actual microphone routing, timing on hardware or which wind thresholds ship enabled.

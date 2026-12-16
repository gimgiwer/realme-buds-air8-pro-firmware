# Main MCU: call playback preset gain

English | [Русский](main-call-gain-processing.ru.md) · [Playback EQ presets](xip-audio-state-islands.md#adjacent-ordinary-playback-eq) · [Final PCM layout](main-call-pcm-output.md)

The direct call-playback equalizer in **1.1.0.90** turns the preset's dB value into a binary32 multiplier **before** its biquads. The checked presets produce approximately **0.08912563** and **0.22386265**. These are local input scalars, not user volume steps, complete EQ gains, or measured output levels.

See also: [Call playback readiness and PCM staging](main-call-playback-readiness.md).

## From the preset to the stored scalar

The constructor at `0x0c100392..0x0c1003fe` chooses between the two known header offsets. At `0x0c0e1a34..0x0c0e1a4a` the initializer reads the binary32 dB field at preset offset `+0x04`, multiplies by the literal `0x3d4ccccd` (binary32 0.05), and calls the upper-SRAM arithmetic helper `0x0035edf8` through `0x0c1b5f50`. Its binary32 result is stored at EQ state offset `+0x14`.

| Intermediate playback branch | Preset file offset | Stored gain | Modeled multiplier word and value |
| --- | --- | ---: | --- |
| Nominal 16 kHz | `0x2060f8` | −21 dB | `0x3db68780` = 0.08912563324 |
| 8 kHz | `0x2062e4` | −13 dB | `0x3e653c40` = 0.22386264801 |

The helper approximates `10^(dB/20)`, not an exact exponent routine. For the two finite preset inputs, the checker rounds the binary32 arithmetic to nearest/even using rational arithmetic; it does not execute or emulate a firmware instruction stream. The coefficients below are the exact stored binary32 words at file `0x01c9e8..0x01ca08`. The conversion at `0x0035ee5a` leaves an unsigned **bit pattern** in the floating-point return register, not a numerically converted float.

```c
// f(hex) reinterprets u32 bits as binary32; rn32 rounds one operation.
float q = rn32(gain_db * f(0x3d4ccccd));
float x = rn32(q * f(0x40549a78));
float t = max(x, -126.0f);
float z = rn32(rn32(t - (float)trunc_i32(t)) + (x < 0 ? 1.0f : 0.0f));
float left  = rn32(t + f(0x42f28c51));
float right = rn32(f(0x41ddd2fe) / rn32(f(0x409af5f8) - z));
float y = fmaf(-z, f(0x3fbebc8d), rn32(left + right));
float gain = f(trunc_u32(rn32(y * 8388608.0f)));
```

## From the scalar to a PCM word

The call playback wrapper `0x0c100510` uses the direct worker at `0x0c0e1cf4` on its no-resize branch. That worker compares the incoming sample count to state offset `+0x0c` before processing. The two newly typed pointer literals at file `0x0e842c..0x0e8430` and `0x0e8458..0x0e845c` link the 8 kHz branch to its playback-frame count and the checked non-8-kHz branch to the stored capture-frame count, respectively. With the nominal 15 ms setup, the counts supplied here are 120 and 240 samples; the non-8-kHz branch is not a general assertion that capture and playback lengths are always equal.

With the stored enable condition (preset header word zero), PCM words are interpreted as signed 32-bit values and widened to binary32 at `0x0c0e1d1c`. They are multiplied by state `+0x14` at `0x0c0e1d20` before the biquads. After filtering, `0x0c0e1d68..0x0c0e1d7c` rounds to the nearest integer with ties away from zero, converts to signed integer, saturates to **−8,388,608 through 8,388,607**, and stores one 32-bit word per sample. This integer rounding is distinct from the binary32 arithmetic rounding used in the model.

Run `python3 -B analysis/verify_main_call_gain_processing.py unpacked.bin` with Capstone 5. The checker verifies the stock image hash, both scalar words, local instruction witnesses and two non-overlapping pointer spans totaling eight bytes. No firmware or device is run.

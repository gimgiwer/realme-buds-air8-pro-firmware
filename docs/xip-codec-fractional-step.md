# Local codec fractional-step tuning

English | [Русский](xip-codec-fractional-step.ru.md) · [Playback synchronization](playback-clock.md) · [Stored rate tables](xip-layout.md) · [RAM1 clock state](ram1-audio.md)

In **1.1.0.90** the codec's two local tuning paths divide the same kinds of clock values in opposite orders and apply the signed correction in opposite directions. The arithmetic below describes how a step word is computed under the shown conditions, not an observed oscillator rate, an active playback or capture route, or a negotiated codec setting.

## Which step is recomputed

The ordinary locked entry calls its selector helper at `0x0c1a5da4 → 0x0c1a5d30`. If the fractional route is selected, the helper restores selector 0 or 1 and tail-calls `0x0c1a5d58 → 0x0c09f4b0`; selector 2 goes to a different helper. The route byte reader at `0x0c09ade4` uses `0x200c8da9`, which is 1 in the copy initializer at file offset `0x23ed2d`. The tune worker separately returns if its local enable byte at `0x200d8cff` is zero.

| Selector | Saved row index and clock word | Ratio | Required bit and step store |
| --- | --- | --- | --- |
| 0, playback | `0x0c09f4ee..0x0c09f4f4`: byte at `0x200d8d28` selects a 16-byte row at `0x2c1d96e0`; read its word at +4 | row clock / reference | `0x100`; add the correction and store to `0x403000ec` at `0x0c09f540` |
| 1, capture | `0x0c09f576..0x0c09f584`: next byte at `0x200d8d29` selects a 12-byte row at `0x2c1d9610`; read its word at +4 | reference / row clock | `0x800`; subtract the correction and store to `0x403000f0` at `0x0c09f5c6` |

Both paths test their own bit in `0x403000e4`, return without recomputing if it is clear, and otherwise clear that bit before changing the step and set it afterward. The clock query at `0x0c09f4f8` or `0x0c09f56e` uses the same veneer at `0x0c1b5b50`. Its target `0x002b6e7c` reads the word at `0x200b96e8`, initialized to 24,000,000 at file offset `0x00b598`. The tune routine queries that word rather than using a hard-coded 24 MHz constant.

## Binary32 and integer stages

For finite positive clock inputs and a correction whose converted delta fits signed 32 bits, the local code is equivalent to the following. Here `f32` rounds to binary32; conversions marked `trunc` discard the fractional part toward zero. The final addition or subtraction keeps only the low 32 bits.

```c
float row = f32((uint32_t)row_clock), ref = f32((uint32_t)reference_clock);
float ratio = capture ? f32(ref / row) : f32(row / ref);
uint32_t base;
float correction_base;
if (ratio < 4.0f) {
    base = (uint32_t)trunc(f32(ratio * 0x1p30f));
    correction_base = f32(base);
} else {
    base = UINT32_MAX;
    correction_base = 0x1p32f;
}
int32_t delta = (int32_t)trunc(f32(correction * correction_base));
uint32_t step = capture ? base - (uint32_t)delta : base + (uint32_t)delta;
```

The `0x0c09f518` and `0x0c09f5a0` branches include equality: for a ratio at least 4 the code loads binary32 `0x4f800000` (2³²) **for the multiplication**, but keeps `0xffffffff` as the separate integer base. In the lower-ratio branch the scale is binary32 `0x4e800000` (2³⁰); the base is truncated to unsigned and converted back to binary32 at `0x0c09f522..0x0c09f52e` or `0x0c09f5aa..0x0c09f5b6`. The subsequent signed conversions at `0x0c09f532` and `0x0c09f5ba` do not round to nearest. The final `ADD` at `0x0c09f53c` and `SUBS` at `0x0c09f5c4` do not saturate.

With the stored 48,000 Hz row clock of 24,576,000, initialized reference 24,000,000 and synthetic correction +2⁻¹², the two paths produce the values below. The correction is numerical input to the local arithmetic, not a drift measurement.

| Example | Ratio word | Integer base | Signed delta | Step word |
| --- | --- | --- | --- | --- |
| Playback, 48,000 Hz row at `0x1c1790` | `0x3f83126f` | `0x41893780` | `0x00041893` | `0x418d5013` |
| Capture, 48,000 Hz row at `0x1c167c` | `0x3f7a0000` | `0x3e800000` | `0x0003e800` | `0x3e7c1800` |

## Literal evidence

The half-open file ranges below add 32 documented data bytes. They do not add code roots or reclassify either rate table.

| Unpacked range | Evidence |
| --- | --- |
| `[0x0875f8,0x087614)` | Seven PC-loaded words: codec enable-byte address, register base, index-pair address, playback table pointer, 2³⁰ scale, capture table pointer and 2³² correction base. |
| `[0x19db5c,0x19db60)` | Odd Thumb pointer `0x002b6e7d` loaded by the shared reference-clock veneer. |

**Reproduce:** `python3 -B analysis/verify_xip_codec_fractional_step.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_codec_fractional_step.py) pins the stock image and compares the static loads and arithmetic against these examples without operating the firmware or hardware.

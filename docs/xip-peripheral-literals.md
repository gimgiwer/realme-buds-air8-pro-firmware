# Main XIP: Elevoc input HPF, multi-EQ and scene data

[Русский](xip-peripheral-literals.ru.md) · [Call audio](call-audio.md) · [CP slot 0](cp0-code.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90** the Elevoc input plugin links two sample-rate banks of high-pass filter (HPF) coefficients. The same part of the MCU image holds a four-profile equalizer and a separate scene-analysis module. This is static evidence about DSP in the image. It does not imply these presets are available in the consumer app or that they ran on any device.

In the assigned `0x0edde2..0x0f2de4` interval, six local literal pools account for **112 of 20,482 bytes**. Four linked spans outside it add **384 bytes** of structurally described data. All file ranges below are half-open offsets in the unpacked image. Code addresses use the Thumb execution alias.

See also: [Voice input gain and high-pass processing](xip-input-plugin-process.md).

## Input plugin high-pass filter

The constructor named `plugin_input` at `0x0c108138` installs the method table at file `0x206cd8`. It logs two separate HPF mode/gain settings at `0x0c1081e0..0x0c10820c`. When creating a filter at `0x0c1082b4`, it reserves one working parameter slot; the HPF setter call at `0x0c1082c6` then invokes `0x0c1065d8`. The latter tests the rate against exactly 8,000 and 16,000. Selector 0 sets the section count to zero, separately from calculating the gain. Selectors 1–4 use index `mode−1`; the setter populates two coefficient sections for each selected row.

The mode pointers come from `0x200cc5e8` (file `0x24256c`) at 16 kHz or `0x200cc5fc` (file `0x242580`) at 8 kHz. Each points to a different 40-byte row, with two sets of five float32s each. The copies at `0x0c10665e..0x0c106694` split each set into two feedback coefficients and three feed-forward coefficients in separate working arrays.

| Mode | Row at 8 kHz (file) | Row at 16 kHz (file) | Half-power frequency from the coefficients |
| ---: | --- | --- | ---: |
| 1 | `0x206c64` | `0x206c8c` | ≈100 Hz |
| 2 | `0x206c14` | `0x206c3c` | ≈120 Hz |
| 3 | `0x206bc4` | `0x206bec` | ≈150 Hz |
| 4 | `0x206b74` | `0x206b9c` | ≈200 Hz |

These are **calculated**, not measured frequencies. The coefficient order used by the routine at `0x0c1062fc` is `a1, a2, b0, b1, b2`. It negates the feedback coefficients at `0x0c10632c..0x0c106330`; the scalar remainder at `0x0c1063c6..0x0c1063e4` uses that same recurrence. For each of the two serial sections the model is `(b0+b1*z^-1+b2*z^-2)/(1+a1*z^-1+a2*z^-2)`, excluding separate gain. All numerators satisfy `b1 = −2*b0` and `b2 = b0`, so the modeled response has a DC zero. The 8 kHz/100 Hz and 16 kHz/200 Hz rows are byte-identical, as expected from equal normalized frequency.

## Multi-EQ and scene modules

- **Four input profiles, eight allocated sections per profile.** The `multi_eq` constructor at `0x0c106f18` installs the table at file `0x206cc0` and requests four equalizer objects with capacity 8 each. Its setter at `0x0c107154` accepts size **0x238**. It passes four `0x8c`-byte profiles at offsets +8, +0x94, +0x120 and +0x1ac to the same builder `0x0c106484`. In each profile that builder reads a nonzero enable word, a gain operand and a section count, then iterates 16-byte entries. Capacity is eight; this does not establish that all entries are active. This software path is separate from the [40-slot hardware coefficient path](eq-coefficients.md).
- **Smoothing before the next block.** In one mix branch, the four literals at file `0x0eef08` are approximately 0.2, 0, 0.02 and 0.98. For finite inputs the instructions at `0x0c106e02..0x0c106e40` save `0.98*w_old + 0.02*max(0, 1.25*(x−0.2))`, where `x` comes from the shared context at +0x68. The sample mix at `0x0c106eea..0x0c106ef8` still uses **w_old** for that invocation. The formula describes this branch, not its scheduling, an on-device time constant, or every mode.
- **Scene arithmetic and diagnostics.** The constructor at `0x0c1071f8` installs a separate table at file `0x206ccc`. Its callback uses 0.1 and 0.9 for weighted updates; it multiplies the diagnostic scalars by 100 before integer conversion. On the route at `0x0c10739c..0x0c1073d8` it adds about `1e-6` to a denominator and clamps the finite ratio to `[0,1]`. The scene labels do not establish which states are observable during playback or the physical units of the internal scalars.

## Exact spans

| File range | What identifies the span |
| --- | --- |
| `0x0eef08..0x0eef18` | Four PC-relative floats for the multi-EQ weight update. |
| `0x0eeffc..0x0ef004` | Two constructor literals: the multi-EQ label and method table. |
| `0x0ef1ec..0x0ef1f8` | Three setter literals: log format, function label, return value. |
| `0x0ef224..0x0ef228` | Scene constructor's method-table pointer. |
| `0x0ef5b4..0x0ef5d8` | Nine scene literals: arithmetic constants, diagnostic pointers and return value; each has a confirmed reader. |
| `0x0f02dc..0x0f0300` | Nine input-plugin constructor literals, including both HPF diagnostic pointers and its method-table pointer. |
| `0x206b74..0x206cb4` | Eight HPF coefficient rows, each 40 bytes. |
| `0x206cc0..0x206ce0` | Eight Thumb pointers: three multi-EQ, three scene and two input plugin. The next word is outside this annotation. |
| `0x24256c..0x24257c` | Four initial HPF pointers for 16 kHz. |
| `0x242580..0x242590` | Four initial HPF pointers for 8 kHz; the word between the banks is not included. |

Run `python3 analysis/verify_xip_peripheral_literals.py unpacked.bin` with Capstone 5. The checker validates the sample hash, literal consumers, calls, tables and response calculation without executing firmware.

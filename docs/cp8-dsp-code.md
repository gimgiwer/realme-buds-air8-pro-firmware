# CP slot 8: LHDC v5 synthesis and fixed-point FFT

English | [Русский](cp8-dsp-code.ru.md) · [Slot 8 data](cp8-data-map.md) · [CP audio](cp-audio.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90** the ordinary slot-8 output path builds its own rotation and window coefficients, then combines a complex transform with a fixed-point windowed output stage. This page traces synthesis arithmetic and **204 bytes of typed instruction literals in 17 disjoint spans**. It does not interpret frame fields, claim a public codec mode, or measure an earbud's output. Code addresses use the CP execution alias; the file intervals below are half-open offsets in the unpacked image.

See also: [LHDC v5 fixed-point data and operations](cp8-fixed-point-detail.md).

See also: [LHDC v5 synthesis rotations and scratch reuse](cp8-synthesis-rotations.md).

See also: [LHDC v5 twiddle generation and rounding](cp8-generated-twiddles.md).

## Setup and output calls

| Caller → callee | Observed role |
| --- | --- |
| `0x002049fe` → `0x00207040` | Initializes the synthesis state and generates coefficient arrays. For positive length `N` it stores `N/2` at state `+8`, `N/4` at `+0xc`, and `N/4 − W/2` at `+0x10`, using integer truncation. Here `W` is the separate window length argument. |
| `0x00207320` → `0x00201680` | Builds the transform state for the `N/4` complex length. It stores a twiddle pointer at state `+0x108` and generates two signed words per complex position. This helper also records factor/remaining-length pairs, not another sample-rate table. |
| `0x00205858` → `0x00204628` | Scales spectral groups before synthesis, using the 160-entry table discussed in the slot-8 data page. Table entries take different branches for nonnegative/negative group parameters, with binary32 scales `2^-20` and `2^-30`, respectively. The worker quantizes the gain and stores 64-bit products shifted by 20; its four-word loop and one-to-three-word tail share that scale. |
| `0x002058d6` → `0x002073a0` | Enters the synthesis worker with third argument 1 on this ordinary route. The call at `0x00207610` goes through `0x00203d50` to `0x00201940`, where the transform layout branches check 120, 240 and 480. Those are complex working lengths, not negotiated sample rates. |

## Rotations, window and overlap

- **Rotation arrays.** The initializer evaluates sine and cosine at phases proportional to `−π·(i+¼)/(N/2)` and `−π·i/(N/2)`. The paired arguments are assembled at `0x00207118..0x00207120` and `0x0020719c..0x002071a0`. The trigonometric calls at `0x00207134`, `0x0020715c`, `0x002071b4` and `0x002071dc` lead to the checked cosine/sine kernels in [Main RAM2](ram2-map.md). Each value is scaled by `2^31` and clamped to a signed 32-bit word. These are Q31-style values, not the sample width of the decoder.
- **Window.** For `i=0..W−1` the mathematical form is `sin((π/2) × sin²((π/2) × (i+½) / W))`. The inner angle comes from `0x0020728e..0x00207296`. The sine at `0x002072a6` is multiplied by itself, the next multiply applies the outer π/2, and `0x002072c8` applies sine again. The code uses finite-precision constants and integer conversion: the formula describes the operations, not independently measured or bit-exact output. The outer π/2 is stored as a binary64 widening of the binary32 constant.
- **Complex twiddle table.** At `0x002016e8..0x002016f6` the builder forms angles from `−2π`, the coefficient index and the complex length. An alternate sign is selected before the trigonometric calls when its flag is nonzero. The output generation uses scale `2^31−1` and a `+0.5` rounding input, separately from the rotation generator's scale. The table stores cosine and sine words at adjacent addresses (`0x0020174a`, `0x00201786`). A square-root estimate used to bound factor selection (`0x00201796` → `0x00209134`) seeds its reciprocal estimate from `0x5f3759df`, then performs one correction and a reciprocal. It is not a trigonometric table.
- **Synthesis arithmetic.** The initial rotation at `0x00207434..0x00207462` uses signed 64-bit products, their sum/difference and extraction after a 31-bit shift. After the transform, `0x00207666..0x002076b0` does the corresponding second rotation and writes into forward and reversed scratch positions. In the checked windowed branch, `0x00207b08..0x00207b26` stores the sum of two signed products after the same 31-bit shift; one operand stream walks backward. The worker retains a separate state slice on exit. This is windowed overlap arithmetic, not digital-to-analog conversion.

## Literal boundaries

| File interval or intervals | Verified contents |
| --- | --- |
| `0x03a628..0x03a648` | Complex twiddle scale and angle constants and the transform factorizers' integer literals. Includes `−2π` widened from binary32 and exact binary64 `2^31−1`. |
| `0x03a680..0x03a684`, `0x03aa00..0x03aa08`, `0x03af24..0x03af28` | Length-240 layout pointers and rounded Q31 multiply constants consistent with `1/5` and `1/3`. The fixed-point multiply is explicit at `0x00201a0e`. |
| `0x03b2d8..0x03b2dc`, `0x03b65c..0x03b664`, `0x03bbd4..0x03bbd8` | The corresponding length-120 words; one third-scale multiply is at `0x00202bb8`. |
| `0x03bda8..0x03bdac`, `0x03c134..0x03c13c`, `0x03c6ac..0x03c6b0` | The corresponding length-480 words; one fifth-scale multiply is at `0x00203140`. The annotated pointers include addresses immediately before arrays because those branches preincrement before their first read. |
| `0x03d1e0..0x03d1f8`, `0x03d4a4..0x03d4ac` | Layout-setup comparisons and the two spectral scales. The setup helper's 95,999/119,999 thresholds apply to an internal calculated value; they are not stream rate limits. |
| `0x040090..0x040098`, `0x04009c..0x0400a8` | Widened π/2; binary32 −π, `2^31`, π/2. All are loaded as operands by `0x00207040`. The middle word `0x040098..0x04009c` is a separately read, non-coefficient literal and is left unannotated. The whole `0x040090..0x0400a8` pool is data, not candidate Thumb code. |
| `0x041c3c..0x041c7c` | Sixteen words used in the ordinary workspace setup called at `0x002043b8`. This includes numeric rate branches, affine fit parameters and default terms. Their presence does not identify which branches execute on hardware. |
| `0x041e6c..0x041e70`, `0x041fb0..0x041fb4` | The root estimate seed and a third-scale constant in the adaptive averaging helper (`0x002045b0` → `0x0020922c`). The latter is not evidence that the whole spectrum is normalized by 1/3. |

Run `python3 analysis/verify_cp8_dsp_code.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp8_dsp_code.py) verifies the slot placement, call chains, opcode anchors, literal bytes and bounds. `--ranges` prints the 17-entry manifest; the local pool boundary is intentionally narrower than a general terminal-call rule. No device, network or firmware execution is required.

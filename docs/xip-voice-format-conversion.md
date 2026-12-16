# Local voice PCM format conversion

English | [Русский](xip-voice-format-conversion.ru.md) · [Headroom arithmetic](cp0-audio-utilities.md#headroom-is-metadata-not-amplification) · [RAM1 copy shim](ram1-utilities.md)

In **1.1.0.90** the voice module named `dtype_cvt` installs a PCM conversion callback per port. Its identical two-float format pair scales both values; it is not a copy. Mono and paired formats use different scaling and rounding. These are local PCM representations, not negotiated Bluetooth settings or measurements from a device.

## Methods and per-port selection

The three Thumb entries at file `0x206b4c` are create `0x0c105974`, process `0x0c105914` and configure `0x0c105970`. The constructor loads the table at `0x0c10599c` and stores it in the returned instance at `0x0c1059a4`. Configure returns zero without reading a parameter record. The constructor requires equal port counts, compares the pair of format halfwords for each port at `0x0c1059e2..0x0c1059e4`, and installs the chosen callback at `0x0c1059f0`.

Process takes a record from each of the two arrays at `0x0c105946` and `0x0c10594a`, passing those records at offsets +8 to the indexed function through `0x0c105960`. The first record supplies the count; use N below for that count. At `0x0c10591c..0x0c105928` the worker converts a shared context halfword at +0x4e to binary32; call this scalar R without assigning it a physical unit. A signed halfword e comes from +0x0a of a passed record, not from the format tag.

The [stock routing table](xip-voice-route-buffers.md) for module `0x000300` at file `0x207048` gives five programmed pairs `0x0200 → 0x0403`. This supports a static selection of the mono widening path for those rows, not evidence that any given call uses it. The other compiled choices can be documented separately from that stock binding.

## The five arithmetic callbacks

In the table, `f32` means a separately rounded binary32 operation. Formulas use nominal small exponents, positive R where divided, and finite values in the ordinary conversion range. One paired element contains two consecutive samples; nothing here assigns physical microphones or left/right channels to them.

| First → second format | Callback | What it writes to the second buffer |
| --- | --- | --- |
| `0x0200 → 0x0403` | `0x0c105bfc` | One float per element: `f32(s16 × f32(1 / 2^(e+15)))`. This path does not use R and clears the second record's exponent after writing samples. |
| `0x0403 → 0x0200` | `0x0c105ba8` | One signed halfword per element. Add binary32 +0.5 for positive x, otherwise subtract 0.5; convert toward zero, then store the low 16 bits. |
| `0x0402 → 0x0804` | `0x0c105a6c` | Two floats per element from two signed halfwords. The common multiplier is `f32(f32(2^(-e) × R) × 2^-15)`; multiply each signed sample by it separately. |
| `0x0804 → 0x0402` | `0x0c105b44` | Two halfwords per element: multiply by `f32(32768 / R)`, convert each product toward zero with no half-unit bias, then store the low 16 bits. |
| `0x0804 → 0x0804` | `0x0c105b04` | Two floats per element; both are multiplied by 32,768 despite the equal format tags. This case is checked before the generic equality branch. |

The mono widening loop at `0x0c105c32..0x0c105c4c` uses the reciprocal of the shifted unit and writes a zero exponent. The paired widening path at `0x0c105a86..0x0c105aa4` uses a reciprocal for e≥0; at `0x0c105ae0..0x0c105afa` it uses the positive power of two for e<0. Both use a signed halfword load for each lane and keep the lane order. The mono narrowing bias comes from `0x0c105bc2..0x0c105be2`; the paired case at `0x0c105b5e..0x0c105b90` has no bias or saturation operation. Neither halfword store is a general clipping rule.

After narrowing, `0x0c105b9a` (paired) and `0x0c105bf2` (mono) call the same headroom helper via `0x0c1b5730 → 0x00207f38`. They scan the halfwords just written, 2N or N respectively, and store the returned halfword in the second record at +0x0a. The headroom count is metadata; it does not shift any samples in those buffers.

With e=1, mono input +8,192 converts to +0.125. With R=2, e=−1, the paired values (+8,192, −12,288) widen to (+1.0, −1.5). In the reverse paired path R=2 makes (+0.25, −0.5) narrow to (+4,096, −8,192). Finally, mono inputs (+2.5, −2.5) narrow to (+3, −3). These are isolated numerical examples, not measurements.

## Equal-pair fallback is separate

When no special case matches and the format tags are equal, the constructor takes the pointer loaded at `0x0c1059b4` and installs it at `0x0c105a3c..0x0c105a3e` through the common store. The callback at `0x0c105a60` tail-branches to the shared copy helper at `0x0c106d7c` without swapping the two record arguments. For a distinct-buffer copy on that branch, the helper reads the first record's pointer into the destination register and the second record's pointer into the source register at `0x0c106d92..0x0c106da0`; the exponent also moves from second to first. This orientation is the reverse of the five arithmetic callbacks. It is not selected by the five checked stock pairs above.

## Literal evidence

These half-open file ranges add 60 documented data bytes. The separately mapped routing descriptor and port rows are not reclassified here.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0eda40,0x0eda60)` | Constructor name and method-table pointers, the generic equal-pair callback, and five arithmetic callback pointers. |
| `[0x0edb00,0x0edb04)` | Paired widening scale 2⁻¹⁵. |
| `[0x0edb40,0x0edb44)` | Equal-pair float multiplier 32,768. |
| `[0x0edba4,0x0edba8)` | Numerator of paired narrowing scale: 32,768. |
| `[0x19d73c,0x19d740)` | Odd Thumb pointer `0x00207f39` in the shared headroom veneer. |
| `[0x206b4c,0x206b58)` | Three odd method pointers. |

**Reproduce:** `python3 -B analysis/verify_xip_voice_format_conversion.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_voice_format_conversion.py) pins the stock image, follows the callback setup and tests nominal local arithmetic without running firmware or hardware.

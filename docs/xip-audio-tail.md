# Main XIP: default ANC IIR and playback dynamic EQ

English | [Русский](xip-audio-tail.ru.md) · [Firmware map](firmware-map.md) · [Sensor FIR](sensor-fir.md) · [Playback EQ installation](eq-installation.md)

In **1.1.0.90**, nine default ANC coefficient records are linked in the Main XIP tail. They are **not** the 14 entries in the ANC mode table. The same region contains a separate three-band **software dynamic EQ** preset for the normal playback setup. It is not the hardware playback EQ preset or the [Elevoc call DRC](audio-gain.md).

See also: [ANC biquad banks and identity sections](xip-anc-iir-bank-preparation.md).

See also: [Dynamic EQ level and gain smoothing](xip-dynamic-eq-gain-update.md).

## Nine ANC IIR defaults

The initialized pointers at file `0x244284..0x2442a8` map to RAM `0x200ce300`. In the image they name nine contiguous `0xaa0`-byte records at file `0x2352c4..0x23b264`. The initialize-and-copy path at `0x0c0f7878..0x0c0f7882` loads pointer zero from this table and copies exactly `0xaa0` bytes to `0x200f6200`. This is a structure-size check, not evidence that every byte in the record is consumed by the ordinary installer.

- The main rate/index selector at `0x0c0ad284` first rejects an unsigned index greater than 8 (returns 1). The argument **50,781** (`0xc65d`) selects this nine-pointer table. The exact arguments **44,100** and **48,000** select two different initialized tables, at `0x200ce2b8` and `0x200ce2dc`. Both contain only row 0 in this image; their other eight pointers are zero. The lookup at `0x0c0ad2b6..0x0c0ad2c0` tests the selected pointer before using it. These are selector arguments and linked defaults, not measured audio rates or promises about runtime tuning.
- The 14×28-byte mode map `0x2c21dafc` supplies separate coefficient indices. The mode-change helper reads old and new mode records via `0x0c0f824e` and `0x0c0f825e`, then can pass the relevant per-path index to the selector with mask 1, 4 or 10 (`0x0c0f82e0`, `0x0c0f830c`, `0x0c0f82fe`). A raw mask value of 10 selects bits 2 and 8 by value, not a tenth record. The presence of a higher index in the mode map does not add a row to this nine-row selector.
- The selector consults path state at `0x0c0ad2c4`; an inactive request can record rate/index and return without staging a set. On the observed staging path `0x0c0b0be4`, bits with values **1, 2, 4, 8** select four `0x2a8`-byte groups at offsets **0, `0x2a8`, `0x550`, `0x7f8`**. The four copy calls at `0x0c0b0c8a`, `0x0c0b0dc4`, `0x0c0b0cba`, and `0x0c0b0cf4` take only the **first `0x154` bytes** of the selected groups. Software preparation at `0x0c0aeeb4` reads a halfword section count at `+6` and copies 24-byte sections starting at `+8`. Its identity filler uses `0x08000000`; word 3 in each stored active section has the same value, consistent with a scale of 2²⁷.

| Row | File offset | Header section counts, mask order 1 / 2 / 4 / 8 |
| ---: | --- | --- |
| 0 | `0x2352c4` | 1 / 8 / 6 / 5 |
| 1 | `0x235d64` | 2 / 8 / 8 / 5 |
| 2 | `0x236804` | 1 / 8 / 8 / 5 |
| 3 | `0x2372a4` | 1 / 8 / 8 / 5 |
| 4 | `0x237d44` | 1 / 8 / 8 / 5 |
| 5 | `0x2387e4` | 1 / 8 / 8 / 5 |
| 6 | `0x239284` | 1 / 8 / 8 / 5 |
| 7 | `0x239d24` | 1 / 8 / 8 / 5 |
| 8 | `0x23a7c4` | 1 / 8 / 7 / 5 |

Mask 8's first `0x154` bytes are identical in all nine defaults; mask 4's are different in every row. Mask 1 has three distinct first halves, and mask 2 has five. The second half of each group starts with the same `0, 0, 1` header (`u32, u16, u16`) and the same single 24-byte coefficient section; the 36 paired prefixes have the same 32 bytes. That similarity does **not** show the second half being installed or identify a physical left/right earbud.

### Bounded versus typed bytes

For row `i` and group `j`, let `p = 0x2352c4 + 0xaa0 × i + 0x2a8 × j` (`i=0..8`, `j=0..3`). The annotation documents `[p, p+0x174)`: the explicitly copied first half and the 32-byte recognizable paired prefix. Any fields not independently read remain unlabeled. The remaining `[p+0x174, p+0x2a8)` stays **untyped**: its bounds are known from the bank, not its function. Other areas around these two findings are not classified in this pass.

## Three-band software dynamic EQ

Playback setup loads `0x2c253270` (file `0x23b270`) at `0x0c1a3ada`, supplies the pointer on the stack, then creates the state with `0x0c1a3af0` → `0x0c0de610`. The parser at `0x0c0de378` reads count 3 from header `+0x10`, then traverses 28-byte entries. The header's float at `+8` is approximately 3.9; the code uses it as an exponent-scaled processing parameter, not a blanket 3.9 dB boost. The three populated bands occupy `0x23b284..0x23b2d8`:

Type 8 and the Q values in the table describe the output sections. The [analysis filters](xip-deq-analysis-band-constructor.md) use type 5 and derive Q from frequency.

| Band | Output type | Gain input | Frequency | Output Q | Level comparison | Smoothing inputs A / B |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 8 | 10 | 100 Hz | 0.5 | −50 | 20 / 200 |
| 1 | 8 | 10 | 3,000 Hz | 1.0 | −50 | 20 / 200 |
| 2 | 8 | 10 | 6,000 Hz | 1.0 | −50 | 20 / 200 |

The `dynamic_eq_process` worker (`0x0c0de814`) is called at `0x002c4454` through veneer `0x002c4850`. It checks the frame dimension and the 16/24-bit sample format. In the 24-bit active branch, it filters samples, averages their absolute values at `0x0c0de8e8..0x0c0de8f8`, computes a level-dependent target and smooths it at `0x0c0de278..0x0c0de326`, and sends the current gain, stored frequency and Q to `0x0c0e13c4` (`0x0c0de940..0x0c0de95c`). Type 8 takes the branch at `0x0c0e17f0`: the normalized angular frequency uses `2πf/Fs`, and Q divides the half-sine term. The worker's separate enable check at `0x0c0de83e..0x0c0de844` means a linked preset and a worker invocation are not proof of an effect in a listening session. The table gives inputs, not measured response, timing or an always-on limiter. The 84 bytes after `0x23b2d8` are not annotated as part of this preset from these reads.

## Reproduce

Run `python3 analysis/verify_xip_audio_tail.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_audio_tail.py) verifies the image and both data digests, the nine pointers and record shapes, the bounded call paths and the three dynamic EQ records. Use `--ranges` for 37 conservative annotations (13,496 bytes). It does not execute firmware or use a device or network.

# CP slot 6: LLAC synthesis workspace and integer output staging

English | [Русский](cp6-synthesis-state.ru.md) · [Generated rotations](cp6-numeric-tables.md) · [Stored synthesis windows](cp6-coefficients.md) · [MCU PCM handling](codec-pcm.md)

In firmware **1.1.0.90**, LLAC clears a transform workspace and converts synthesized floating-point samples directly into signed 32-bit work words. Both checked format branches write full words, but they quantize differently. This pass adds **24 bytes in three CP text 6 literal spans**; the initialized runtime buffers are not more bytes in the file map.

See also: [LLAC post-transform arithmetic](cp6-post-transform-math.md).

## Workspace initialization and extent

The length setup uses signed multiply-high and shifts at `0x00208382..0x00208388` to divide the positive context input by 100. The case tested against 44,100 at `0x002083a0` overrides the usual result with 440; the 48,000 setup divides to 480. On the checked synthesis setup path, the half-length write at `0x00208462..0x00208466` produces N=220 or N=240 at context `+0x20`.

At `0x00208316..0x00208320`, setup passes `N/2` and the object at channel `+0xf70+0x0c` into `0x002081e4`. The helper gets a nested work object from work-pointer slot 17 at `0x002081fe`. It writes byte 255 at offset zero, writes `N/2` as a word at offset `+4`, and clears **100 bytes starting at `+0x10`** (`0x0020820a..0x00208212`). It then writes the work-pointer slot 20 address at `+0x10`, `N/2` at `+0x18`, and `−1` at `+0x1c`. These writes replace part of the zero fill. The store at `0x00208228` writes the nested object's address to the owning channel at `+0xf80`; the initial byte's role is not established.

The channel worker at `0x00200b84` reads that object pointer from channel `+0xf80`, then the workspace pointer from object `+0x10`. It calls the byte-fill routine at `0x00200bd0` with value zero and **4N bytes**, i.e. 880 or 960. This is separate from the 100-byte setup fill. The synthesis call at `0x00200c00` receives channel `+0x7f0` for the working output and `+0xbb0` for the overlap-state stream. The length-240 branch reads from the overlap-state stream and writes to the working output at `0x0020651e..0x0020652a`, with the corresponding length-220 operation at `0x00206784..0x00206790`.

## Two numeric conversions, one work-word width

The selector at `0x00200c04..0x00200c08` branches on **exactly 16**. For the finite floating-point values considered here, both branches compare against −32768 and +32767; values outside that interval take explicit saturation branches. Both consume samples from channel `+0x7f0` and write four consecutive signed 32-bit words per loop. For N=220 or N=240, that covers N samples and 4N bytes on each side.

| Selector | In-range conversion | Integer saturation endpoints | Representative conversion instructions |
| --- | --- | --- | --- |
| 16 | `trunc(x)` | −32,768 and +32,767 | `0x00200d36`, `0x00200da2` |
| Other value in this worker | `trunc(x × 256)` with eight fractional bits | −8,388,608 and +8,388,352 | `0x00200c38`, `0x00200cb0` |

For example, `x=1.5` yields **1** on the first branch and **384** on the second. The latter is not widening an already converted halfword; it scales before conversion. Its positive ceiling is **+8,388,352**, not +8,388,607. These work-word formats do not establish which selector the product uses on a given connection or what precision a speaker receives.

## Stored words

All file intervals are half-open offsets in the unpacked image. No new code roots or exclusions are required: all three spans were already outside the candidate Thumb walk.

| File interval | Bytes | Confirmed contents |
| --- | ---: | --- |
| `[0x02d3b4,0x02d3bc)` | 8 | Binary32 clip thresholds +32767 and −32768 |
| `[0x02d3bc,0x02d3c8)` | 12 | Signed saturation words +8,388,352, −8,388,608 and −32,768. The +32767 non-scaled result is an instruction immediate. |
| `[0x034ac0,0x034ac4)` | 4 | Multiply-high constant for the synthesis length division by 100 |

**Reproduce:** `python3 -B analysis/verify_cp6_synthesis_state.py unpacked.bin` with Capstone 5. Add `--ranges` for the annotation TSV. The [checker](../analysis/verify_cp6_synthesis_state.py) verifies the digest, addresses, extent arithmetic, store widths and literal bytes without running the firmware.

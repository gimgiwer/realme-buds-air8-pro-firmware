# CP slot 6: LLAC mixed-radix transform code

English | [Русский](cp6-dsp-code.ru.md) · [MDCT coefficient windows](cp6-coefficients.md)

In **1.1.0.90**, the ordinary LLAC MDCT path calls a floating-point transform helper at `0x002039a8`. Its size-220 and size-240 branches use different mixed-radix pipelines on **110 and 120 complex pairs**, respectively. This pass proves the data movement, four in-place kernel sizes, normalization and six literal pools. It does not derive a complete numerical replacement for the transform or test firmware execution.

See also: [LLAC eight-pair transform and rounding](cp6-radix8-butterfly.md).

See also: [LLAC ten-pair arithmetic for the 110-pair transform](cp6-radix10-butterfly.md).

## Pre-rotation, sizes and normalization

The MDCT synthesis helper `0x002064d0` calls `0x002039a8` at `0x002064e6`. The latter computes the half-length at `0x002039c2` and the scalar `1/sqrt(N/2)` at `0x002039dc..0x002039e6` for the nonnegative length. It passes through a square-root fallback at `0x002064a6` on the other branch. In the first rotation at `0x002039fc..0x00203a30`, an even-position sample and the corresponding reverse-order input sample form a pair. With pair `(x,y)` and rotation coefficients `(a,b)`, the operations give `(x*a - y*b, x*b + y*a)`, including fused operations. After the mixed-radix stages, the post-rotation writes the scaled real component forward and the scaled negative imaginary component in reverse order (`0x00203abe..0x00203ace`). The branch test at `0x00203a84..0x00203a8a` selects on the actual MDCT length, not on a codec identifier.

## Exact gather and transpose

In the table, `i` and `j` run from zero up to the number of rows and columns minus one. The gather places source complex index `P(i,j)` at destination `i * columns + j`. Between the two kernel stages the code transposes that grid exactly. These two permutations are of the Good–Thomas (Chinese-remainder) form for coprime factors. The checker verifies both 32-bit words of **every** complex pair per movement, 920 word moves in all.

| MDCT length | Grid | Source index `P(i,j)` | Gather entry | First kernel stage | Transpose entry | Second kernel stage |
| --- | --- | --- | --- | --- | --- | --- |
| 220 | 10 × 11 | `(11*i - 10*j) mod 110` | `0x00203b1e` | 10 calls to `0x00202e68` starting at `0x00204180`, stride 88 bytes | `0x002041cc` | 11 calls to `0x00202c08` starting at `0x0020482e`, stride 80 bytes |
| 240 | 15 × 8 | `(16*i - 15*j) mod 120` | `0x00204ee6` | 15 calls to `0x002032d8` starting at `0x002055ec`, stride 64 bytes | `0x00205660` | 8 calls to `0x00203458` starting at `0x00205d62`, stride 120 bytes |

Each primitive reads and writes exactly its contiguous block of complex pairs through the same address argument. Thus the four routines are **in-place** 11-, 10-, 8- and 15-pair butterflies. The table does not assign signs or normalization to each primitive beyond the checked arithmetic or infer a runtime performance result.

## Literal pools

All intervals are half-open offsets in the unpacked file. Each word has a verified PC-relative load.

| Span | Bytes | Contents |
| --- | ---: | --- |
| `[0x02f414, 0x02f424)` | 16 | Four binary32 sine/cosine values for the 10-pair kernel |
| `[0x02f86c, 0x02f894)` | 40 | Five sine values and five cosine magnitudes for the 11-pair kernel |
| `[0x02fa0c, 0x02fa14)` | 8 | Binary32 values of `+1/sqrt(2)` and `-1/sqrt(2)` for the 8-pair kernel |
| `[0x02ff08, 0x02ff64)` | 92 | 23 binary32 operands for the 15-pair kernel, including verified signed `sqrt(3)/2` values |
| `[0x032a80, 0x032a8c)` | 12 | MDCT assertion string pointers |
| `[0x03473c, 0x034754)` | 24 | Exponent-table pointers, the binary32 multiplier 100, and scaling diagnostic pointers |

The last two spans follow terminal diagnostic calls at `0x002064c0` and `0x00208178`. Both call `0x002bc7f0`; after formatting, it reaches the abort path at `0x002bc810`. If its signal call returns, `0x002bc7e8..0x002bc7ea` enters a veneer to the common exit routine `0x0c0b3308` with a nonzero argument. That routine calls the [previously verified terminating diagnostic](cp0-tail.md) through `0x0c1b60c0`. Stopping fall-through at these **two exact callsites** removes 40 false instruction-candidate bytes; the annotation list includes 36 of those bytes and leaves a separate runtime-context word untouched. The slot-6 census drops from 49,430 to 49,390 candidate bytes rather than adding roots.

**Reproduce:** `python3 analysis/verify_cp6_dsp_code.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_cp6_dsp_code.py) compares instruction operands and index arithmetic and tests representative trigonometric literals. It does not run the firmware, decode a stream or extract any auxiliary transformation data.

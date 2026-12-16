# CP slot 8: LHDC v5 PCM output layouts and word encodings

English | [Русский](cp8-pcm-output-layout.ru.md) · [Slot-8 PCM rounding](cp8-local-audio-math.md) · [Quantized synthesis overlap](cp8-quantized-overlap-replay.md) · [Compare LLAC packing](cp6-local-sample-staging.md)

The slot-8 output packer in stock **1.1.0.90** has three distinct word encodings and can either preserve two planes or interleave them. It works on already-produced 32-bit sample words; it is not the synthesis quantizer, a negotiated mode or a lossless selector. This covers the nominal, nonempty local path with one or two lanes and a separate output buffer.

See also: [LHDC v5: following quantized words into PCM lanes](cp8-quantized-pcm-lane-join.md).

## Two planes, one local layout byte

The utility retains its destination in r5 at `0x0020653c` and reads the staging base from object +`0x38` at `0x002065bc`. It also passes that base in r1 to the per-block decoder at `0x0020660e..0x00206612`. On the later packing path it reads the per-plane word count N from object +`0x30` and the lane count L from +`0x14`. At `0x002066b8..0x002066ca` it builds a temporary pointer array at sp+0x44 with a byte stride of 4N. Lane A is the first N work words, and B begins 4N bytes after A. These are local labels, not physical channel assignments.

All three encodings interleave only when the byte at object +`0x1c` is nonzero **and L is 2**. The decisions are at `0x002066de..0x002066f4`, `0x00206b1a..0x00206b20` and `0x00206b58..0x00206b5e`. Otherwise the output stays in lane order, with all of A before all of B when L is 2. A nonzero byte makes no second lane appear on the one-lane path.

## Width selects the bit operation, not the plane layout

| Width word at object +8 | Conversion of one work word v | Bytes per sample | Planar / pair-loop evidence |
| ---: | --- | ---: | --- |
| 16 | Store low 16 bits; no rounding or saturation here. | 2 | `0x00206b76..0x00206b80` / `0x00206c50..0x00206c64` |
| 32 | Store the low 32 bits of v shifted left eight; the new low byte is zero. | 4 | `0x00206b36..0x00206b44` / `0x00206c1e..0x00206c36` |
| Other, such as 24 | Copy the full work word unchanged. | 4 | `0x00206854..0x0020686c`, `0x00206ae4..0x00206b10` / `0x0020670e..0x0020675e` |

The width comparisons are at `0x002066cc..0x002066d6`. On the checked setup call, `0x00206276..0x00206284` substitutes **24** in the argument register when the stored width is **32**; the later output packer still reads and tests the stored word. Consequently the 32 selector's left shift is a separate representation step, not 32-bit synthesis precision. Unlike the [slot-6 LLAC packer](cp6-local-sample-staging.md), this packer does not copy all non-16 work words verbatim. These branch definitions do not say what widths were advertised, admitted by other checks, or selected on a connection.

```text
s = 2 if width == 16 else 4
pairs = flag != 0 and L == 2

for each lane j and sample i:
    v = staging[j*N + i]
    t = v << 8 if width == 32 else v
    d = (L*i + j if pairs else j*N + i) * s
    store_low_bytes_little_endian(out + d, t, s)
```

On the raw full-word path, `0x002066e2..0x002066e8` separates N into a multiple of four and a tail of zero to three. The two-lane interleaver advances each plane by 16 bytes and the output by 32 per quartet; its tail at `0x0020677a..0x002067ac` takes the same A-then-B pairs. The planar branch's scalar/combined loads write the same raw words, with a second lane only when L is 2. The computed local extent in r4 is **2NL** on the 16 path (`0x00206b8e..0x00206b92`) and **4NL** on the word paths (`0x002068aa..0x002068ae`). The common exit at `0x002068ca` restores a separate saved value in r6. The length goes to the caller-supplied pointer loaded at `0x0020652c` and written through at `0x00206564`; the scalar return moves r6 to r0 at `0x00206576`.

## Finite host controls

Take A = [−8388608, −32769, −32768, −1, 0, 32767, 8388607] and B = [1193046, 32768, 257, −258, 1, −2, 6636321], with N=7. These are arbitrary supplied work words; values outside the 16-bit range test that the packer itself stores only the low halfword. The first pair below is expressed as output bytes in order, not as host-endian integers.

| Width | Bytes for two lanes | First interleaved pair |
| ---: | ---: | --- |
| 16 | 28 | `00 00 56 34` |
| 24 | 56 | `00 00 80 ff 56 34 12 00` |
| 32 | 56 | `00 00 00 80 00 56 34 12` |

The [checker](../analysis/verify_cp8_pcm_output_layout.py) pins the stock image and witnesses the loop geometry, word encodings and six whole-output fingerprints. It separately compares one- and two-lane host loops for N=1, 2, 3, 4, 7 and 12; these are synthetic tests of the packing formula, not established device block sizes. No new roots, data annotations, device use or firmware execution.

```sh
python3 -B analysis/verify_cp8_pcm_output_layout.py unpacked.bin
```

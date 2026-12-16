# CP8: how two 15-pair groups become 30

English | [Русский](cp8-radix2-combination.ru.md) · [Layout by size](cp8-data-map.md) · [Reconstructed twiddles](cp8-r240-twiddle-replay.md)

The 120- and 480-pair branches in stock 1.1.0.90 each have a merge that the [240-pair schedule](cp8-radix4-final-combination.md) skips. Each takes **two groups of 15 complex pairs** and replaces them with their scaled sum and difference after rotating the second group. Despite the different table sizes and strides, these two branches use the same 15 rotation pairs in the checked zero-flag calculation.

See also: [LHDC v5 four-way merges at lengths 120 and 480](cp8-outer-radix4-merges.md).

See also: [LHDC v5 three-way merges at lengths 120 and 480](cp8-three-way-merges.md).

## Which pairs meet

The branch at `0x00201940` saves the state pointer and selects a working length. Write B for the incoming work pointer in r2. Both branches save a cursor that begins at B−72 bytes. It advances by 40 bytes between five-pair gathers. A counter advances on each gather, resets after three and increments a second counter. When the second counter reaches two, the merge consumes 30 pairs and clears that counter. This gives **four** merges for 120 pairs and **sixteen** for 480.

| Length | Setup and advance | Three-gather test | Two-group test and loop | Advance to the next group |
| ---: | --- | --- | --- | --- |
| 120 | `0x002025b6..0x0020260c` | `0x00202b68..0x00202b7c` | `0x00202de4..0x00202e88` | `0x00202e8a..0x00202e98` |
| 480 | `0x00203084..0x002030e4` | `0x0020365a..0x00203670` | `0x002038be..0x00203960` | `0x00203962..0x00203970` |

For the first merge the saved cursor is B−72+5×40 = B+128. At position k the loop reads two pairs at cursor−128 and cursor−8, then advances the cursor by eight and writes at offsets −136 and −16. Thus the original pair slots are reused: k and k+15 in the local block. The next block starts 240 bytes later.

## A shared set of rotations

The table base T comes from state +`0x108`. A separate pointer starts at T+step, reads at pointer−step, adds step and stops when the advanced pointer equals T+16×step. The 120-pair branch uses step = 32 bytes and stops at T+512. The 480-pair branch uses step = 128 and stops at T+2048. Hence the indices are 4k and 16k for k = 0…14. The phase fractions agree because 4k/120 = 16k/480 = k/30. The checker compares all 15 pairs of **integer words**, not just the fractions.

```text
for k = 0..14:
    a = arithmetic_shift_right(work[k], 1)
    b = arithmetic_shift_right(work[k+15], 1)
    t = twiddle[k * (R/30)]
    p.re = round_q31(b.re*t.re - b.im*t.im)
    p.im = round_q31(b.im*t.re + b.re*t.im)
    work[k]    = wrap32(a + p)
    work[k+15] = wrap32(a - p)
```

All shifts and final sums act on each signed component separately. Each combined 64-bit product gets **one** bias of 2³⁰ before extracting bits 31–62. The shifted inputs are also stored temporarily in the same slots before the final writes. For example, from (−3, −1) and (215, −465), the shifts produce (−2, −1) and (107, −233), not halves truncated toward zero. At k = 7 the reconstructed rotation (224473078, −2135719516) gives p = (−221, −131). The two results are (−223, −132) and (219, 130).

Run `python3 -B analysis/verify_cp8_radix2_combination.py unpacked.bin`. The [checker](../analysis/verify_cp8_radix2_combination.py) verifies the image, the two instruction sequences, every pair address in this stage and a synthetic example at each rotation. It does not execute the firmware, establish either complete transform, identify a sample rate or test lossless playback.

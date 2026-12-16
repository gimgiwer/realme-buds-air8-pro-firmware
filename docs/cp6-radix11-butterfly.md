# CP slot 6: the 110-pair branch's eleven-point butterfly

English | [Русский](cp6-radix11-butterfly.ru.md) · [Mixed-radix layout](cp6-dsp-code.md#exact-gather-and-transpose) · [Following ten-point stage](cp6-radix10-butterfly.md)

Stock **1.1.0.90** CP6 uses an eleven-point complex butterfly as the first stage of the 110-complex-pair transform for synthesis length **220**. Ten calls at `0x00204180..0x002041c8` enter `0x00202e68` on consecutive 88-byte groups. The kernel replaces all eleven pairs in place before the transpose at `0x002041cc`. This is the complete local eleven-point arithmetic, not the surrounding synthesis or a measured output.

See also: [LLAC 110-point transform and output order](cp6-r110-joined-transform.md).

## Pair grouping and the exact accumulation order

The first five complex sums and differences pair j with 11−j. At each k from 1 to 5, the sums are multiplied by signed cosine coefficients and the differences by signed sine coefficients. The kernel handles the partner output 11−k with the same center and opposite cross terms. Each five-term dot calculation starts with a **separately rounded product for j=2**, then uses fused terms at j=1, 3, 4 and 5, in that order. The imaginary output adds the signed sine contribution to x[0].im before adding the cosine sum; the real output instead adds the cosine sum first.

The ten coefficient magnitudes already occupy the [mapped half-open pool](cp6-dsp-code.md#literal-pools) `[0x02f86c,0x02f894)`. For row (k,j) let r=(k×j) mod 11 and m=min(r,11−r). Use the magnitudes indexed by m below. The cosine sign is positive for m=1,2 and negative for m=3,4,5; the sine sign is positive for r≤5 and negative otherwise. The compiled instruction sequences encode these signs with multiplies, sign-negated multiplies and fused add/subtract operations rather than sign words in the table.

| Harmonic remainder magnitude | Cosine magnitude word / offset | Sine magnitude word / offset |
| ---: | --- | --- |
| 1 | `0x3f575c64` / `0x02f884` | `0x3f0a6770` / `0x02f878` |
| 2 | `0x3ed4b147` / `0x02f880` | `0x3f68dda4` / `0x02f874` |
| 3 | `0x3e11bafb` / `0x02f888` | `0x3f7d64f0` / `0x02f86c` |
| 4 | `0x3f27a4f4` / `0x02f88c` | `0x3f4178ce` / `0x02f870` |
| 5 | `0x3f75a155` / `0x02f890` | `0x3e903f40` / `0x02f87c` |

```text
for j = 1..5:
    A[j] = x[j] + x[11-j]
    B[j] = x[j] - x[11-j]

dot(bank, coeff, component):
    s = b32(bank[2][component] * coeff[2])
    for j in (1,3,4,5):
        s = fma32(bank[j][component], coeff[j], s)
    return s

DC = ((((x[0] + A[1]) + A[2]) + A[3]) + A[4]) + A[5]
for k = 1..5:
    C = (dot(A,cos_coeff[k],re), dot(A,cos_coeff[k],im))
    S = (dot(B,sin_coeff[k],re), dot(B,sin_coeff[k],im))
    Y[k]    = ((x[0].re + C.re) + S.im, (x[0].im - S.re) + C.im)
    Y[11-k] = ((x[0].re + C.re) - S.im, (x[0].im + S.re) + C.im)
```

Ordinary sums and differences above round each component to binary32 before the next operation. The fused operations round once. The sine path also computes a sign-reversed accumulation from the beginning with a negative seed product and the opposite fused terms; the equivalent signed expressions above concern finite numerical values, not the sign encoding of zero or nonfinite inputs. Store order is interleaved but the real/imaginary words end up at offsets 8k and 8k+4 for every local output k.

## Static and numerical checks

The [checker](../analysis/verify_cp6_radix11_butterfly.py) verifies the signed coefficient choices, source pairs, exact operation dependencies and all **22 destination words**. Its static check treats addition as commutative at one rounding boundary and uses finite negation symmetry, but does not reassociate an addition or fuse an earlier product. It also checks the DC addition order and return at `0x002032ac`.

For a simple host check with only x[1].re=2 and x[2].re=3 nonzero, the real word of Y[1] is **`0x403b70ac`**. Starting the cosine sum with the j=1 product and then applying j=2 instead would give **`0x403b70ad`**. A separate mixed complex vector uses all eleven inputs and the largest real or imaginary difference versus a direct forward DFT is about **0.00000110**. These are synthetic checks, not a general error bound or hardware measurements.

No new data annotations or code roots are needed. Reproduce on the pinned stock image without executing firmware:

```sh
python3 -B analysis/verify_cp6_radix11_butterfly.py unpacked.bin
```

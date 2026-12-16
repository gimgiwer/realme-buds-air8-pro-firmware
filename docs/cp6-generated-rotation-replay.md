# CP6: generated rotations and the two real transform sizes

English | [Русский](cp6-generated-rotation-replay.ru.md) · [Rotation setup](cp6-numeric-tables.md) · [R=110 core](cp6-r110-joined-transform.md) · [R=120 core](cp6-r120-joined-transform.md) · [Separate overlap stage](cp6-post-transform-math.md)

Stock **1.1.0.90** CP6 uses the same binary32 wrapper around its 110- and 120-complex-pair transforms. The pre/post tables are generated, not read from the stored synthesis windows. Ignoring finite-precision rounding, the wrapper and each forward core implement an **orthonormal DCT-IV** on 220 or 240 real words before the separate overlap stage. This is a static reconstruction with synthetic host checks, not a decoded stream or a device measurement.

See also: [LLAC overlap order with synthetic weights](cp6-window-history-composition.md).

## Exact generation order and branch selection

Let N be the setup length, R=N/2, and K the binary32 word **`0xc0490fdb`** at `[0x0348ec,0x0348f0)`. Setup at `0x00208294..0x002082bc` converts i and N, then computes each of the R pairs in each array with these separate binary32 operations. Here `RN32` rounds to binary32; neither dividing K first nor replacing K with mathematical −π reproduces those operations.

```text
preangle[i]  = RN32(RN32(RN32(i + 0.25) * K) / N)
postangle[i] = RN32(RN32(i * K) / N)
pre[i]  = (cos32(preangle[i]),  sin32(preangle[i]))
post[i] = (cos32(postangle[i]), sin32(postangle[i]))
```

The producer calls cosine (`0x002082c0`, `0x002082ea`) through `0x0020d228` to `0x0c1b2f28`, and sine (`0x002082d6`, `0x002082fe`) through `0x0020d2a8` to `0x0c1b2fb0`. It stores cosine then sine in the pre array at object +4 (`0x002082ce`, `0x002082e6`) and the post array at +8 (`0x002082fa`, `0x0020830a`). The last store precedes the loop branch at `0x0020830e`. At post index zero the results have words `0x3f800000`, `0x80000000`: positive one and negative zero. For these lengths all other phases are strictly between −π/2 and zero.

The [XIP binary32 wrappers](xip-f32-eq-trig-kernels.md) use the absolute-word cutoff `0x3f490fd8`. Each table has exactly R/2 direct phases and R/2 phases using the [near reducer](xip-f32-medium-angle-reduction.md) with signed quadrant −1; none use its extra near-π/2 subtraction. Thus `cos32`/`sin32` in the reduced half are the sine kernel with tail enabled and the negative of the cosine kernel, respectively. Neither the medium nor the large-argument paths are needed for these arrays.

The wrapper dispatches N=220 to `0x00203b1e` and N=240 to `0x00204ee6` at `0x00203a84..0x00203a8a`. Both natural-order results feed the [same fused rotation and parity stores](cp6-r120-rotation-wrapper.md) at `0x00203a96`. The loop takes two pairs per pass, giving 55 or 60 passes; the even and reverse-odd destinations cover all N words. The real scale comes from `0x002039dc` and `0x002039e6`, an independently rounded square root followed by a division.

| N | R | `sqrt32(R)` word | `RN32(1/sqrt32(R))` word |
| ---: | ---: | --- | --- |
| 220 | 110 | `0x4127cf36` | `0x3dc344e6` |
| 240 | 120 | `0x412f456f` | `0x3dbaf4ba` |

## Why the real transform is DCT-IV

Take the ideal arithmetic, using mathematical π, in which the core is an unnormalized forward R-point DFT. For pair i and natural frequency q, the three rotations together have angle `−θ`, where `θ = π/N × ((4q+1)i+q+1/4)`. For source j=2i and destination k=2q, this is `θ = π/N × (j+1/2)(k+1/2)`. Pair input `x[j]+i·x[N−1−j]` contributes `x[j] cos θ + x[N−1−j] sin θ` to even output k. For the reverse odd destination N−1−k, the stored negative imaginary part contributes `x[j] sin θ − x[N−1−j] cos θ`. Reflecting the DCT-IV cosine argument across either source or destination gives those same signs. The scale `1/sqrt(R)=sqrt(2/N)` completes the ideal formula:

```text
Y[k] = sqrt(2/N) * sum(x[j] * cos(pi/N * (j+1/2) * (k+1/2)), j=0..N-1)
```

The ideal real transform applied twice returns the input. This identity does not remove any rounding steps or make the firmware’s finite path self-inverse bit for bit.

## Host checks and controls

The checker reconstructs all **460 generated complex pairs**, keeps the stock signed kernel coefficients and compares each word to a high-precision Taylor reference at the **same rounded angle**. No result is more than one binary32 step away; the number of differing scalar words is in the table below. Separately, moving the scalar division before multiplication changes 47 pre-table words at N=220 and 32 at N=240. At N=220, i=4, that moves the angle from `0xbd7895ef` to `0xbd7895ee` and its sine from `0xbd786ee0` to `0xbd786edf`.

The complete host calculation then uses those generated arrays and the appropriate rounded butterfly stages. The direct real reference below uses mathematical angles, rather than the reused complex core or machine trig arithmetic. A negative control drops the quarter offset by supplying the post array as the pre array. The mixed input is the sequence `(((63*j*j+13*j+9)%137)-68)/8`; the impulse is 1 at index N−1.

| N | Pre/post scalar words differing from same-angle reference | Peak impulse difference to ideal DCT-IV | Peak mixed difference | Peak mixed difference without pre offset |
| ---: | ---: | ---: | ---: | ---: |
| 220 | 19 / 20 | 1.335e−8 | 2.248e−6 | 0.074197 |
| 240 | 23 / 26 | 1.123e−8 | 3.473e−6 | 0.063808 |

The [checker](../analysis/verify_cp6_generated_rotation_replay.py) pins the stock image, instruction anchors, generated coefficient and output fingerprints, and both ideal comparisons. This report adds no byte ranges or code roots. It stops before the separate stored-window and history calculations.

```sh
python3 -B analysis/verify_cp6_generated_rotation_replay.py unpacked.bin
```

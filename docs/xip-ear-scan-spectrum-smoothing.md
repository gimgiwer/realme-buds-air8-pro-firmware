# Main XIP: ear-scan difference smoothing and mixed-sign gate

English | [Русский](xip-ear-scan-spectrum-smoothing.ru.md) · [Earlier spectrum calculation](xip-ear-scan-spectrum.md) · [Ear-scan overview](hearing-and-ear-scan.md)

After the earlier spectrum stage, the accepted local scan path in stock **1.1.0.90** forms a 129-word reference-minus-measurement spectrum, smooths it into a separate buffer, and checks for both signs in a configured inclusive bin range. This covers the arithmetic after entry into that path, not how the entry is enabled, later ranking, communication between devices or any physical or clinical result.

See also: [Ear scan: frequency, gain and Q limits](xip-ear-scan-local-eq-row-limits.md).

## Reference, differences and endpoint replacement

The call at `0x0c092468` loads its second input from the local reference buffer. The initializer at `0x0c092f90` copies the 516-byte embedded reference first to stack scratch and then into that reference buffer, and the caller’s first input comes from its earlier averaged spectrum. The loop at `0x0c093f02..0x0c093f14` subtracts **measurement from reference**, with one binary32 subtraction for each of the 129 words.

The raw difference and smoothing arrays are distinct, adjacent 516-byte spans. At `0x0c093f36` and `0x0c093f3a`, raw bin 0 is replaced by bin 1 and raw bin 128 by bin 127 before the five-term interior loop. Consequently the embedded reference’s final word (`0xff800000`, negative infinity) is not part of any smoothed word: its initial difference is overwritten. This is a dependency statement about that known endpoint, not a model of non-finite arithmetic in the other bins.

## Different operation orders at the two edges

At `0x0c093f26..0x0c093f2e`, the first interior bin is the fused `D2+2×D1` divided by 3. At `0x0c093f86..0x0c093f96`, the last interior bin uses **two separate additions** of D127 to D126, then divides by 3. The other interior bins use five terms summed in ascending index order, not a recurrent sum and not a convolution in the same buffer. The interior cursor runs 125 steps for bins 2 through 126 (`0x0c093f50..0x0c093f84`). The routine copies all 129 completed words back over the difference buffer at `0x0c093fa2..0x0c093fb0` before reading the search interval.

```text
# RN is binary32 rounding; FMA is a fused binary32 operation.
D[0:129] = [RN(R[i] - M[i]) for i in 0 .. 128]
D[0], D[128] = D[1], D[127]
Y[0] = D[1]
Y[1] = RN(FMA(2, D[1], D[2]) / 3)
for i in 2 .. 126:
    t = D[i-2]
    for j in i-1 .. i+2:
        t = RN(t + D[j])
    Y[i] = RN(t / 5)
Y[127] = RN(RN(RN(D[127] + D[126]) + D[127]) / 3)
Y[128] = D[127]
D[0:129] = Y[0:129]
```

## Inclusive search in the smoothed array

The configuration initializer sets signed halfword bounds **7** and **84** at `0x0c093d22..0x0c093d30`. The worker reloads those fields at `0x0c093fb2..0x0c093fba` and finds the minimum and maximum of the smoothed values. Both endpoint bins of that configured interval participate. For finite values it proceeds to candidate selection only if the maximum is **strictly positive** and the minimum is **strictly negative** (`0x0c09401c..0x0c09402e`). If either required sign is absent, including equality with zero, it writes six zero words into each of the three output arrays and returns 1.0 at `0x0c0940e6..0x0c094102`. This return value labels this local branch, not an ear-fit outcome.

## Finite host controls

The checker uses mirrored raw edge values D1=D127=`0x3dcccccb`, D2=D126=`0x3e4cccce`. All other interior raw differences are `(((37*i+9) mod 73)-36)/64`. A separate finite reference and measurement produce those differences before filtering. The left smoothed interior word at index 1 is `0x3e088888`, while the right at index 127 is `0x3e088889`. The equal inputs with opposite association make the one-ULP difference visible. The checker fingerprints all 129 output words and verifies that replacing the discarded raw endpoint again has no effect.

With otherwise-zero differences, put +5 at raw bin 30 and −5 at one test position. A negative raw bin at 5 or 86 reaches the inclusive search edges 7 or 84 after smoothing; a negative at 4 or 87 does not. A zero lower extreme with only a positive contribution fails the sign test. These are synthetic mathematical controls and not measurements from a device.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x07a554,0x07a558)` | Reference buffer pointer in the arithmetic caller. |
| `[0x07afb8,0x07afc0)` | Embedded reference source and destination pointers. |
| `[0x07bdec,0x07bdf4)` | Two initialized bound-field pointers. |
| `[0x07c224,0x07c23c)` | Difference/smoothing cursor pointers and the two bound-field readers. |

The [checker](../analysis/verify_xip_ear_scan_spectrum_smoothing.py) verifies the pinned image and 44 newly classified pointer bytes. The embedded reference table and instruction roots are not reclassified. No firmware or device runs are needed.

```sh
python3 -B analysis/verify_xip_ear_scan_spectrum_smoothing.py unpacked.bin
```

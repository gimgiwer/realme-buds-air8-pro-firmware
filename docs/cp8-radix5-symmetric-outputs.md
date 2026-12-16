# CP slot 8: symmetric radix-5 outputs in the 240-pair transform

English | [Русский](cp8-radix5-symmetric-outputs.ru.md) · [Radix-5 entry and local Y0](cp8-radix5-input-normalization.md) · [Following radix-3](cp8-radix3-combination.md) · [Final radix-4 merges](cp8-radix4-final-combination.md)

Stock **1.1.0.90** CP8 computes the four nonzero-index outputs of the local **240-pair** radix-5 butterfly as two symmetric pairs. Every scalar contribution is rounded separately before combining it with the other rounded contributions. This completes the local five-output reconstruction begun with the [input and Y0 pass](cp8-radix5-input-normalization.md); the five outputs are an intermediate stage, not five bins measured at a device.

## Where the terms come from

Let v0 through v4 be the five already-prepared complex pairs. In the checked 240 path, v0 has the rounded one-fifth scale and no first complex multiply; v1 through v4 also have that scale and the rounded complex multiplication from the preceding pass. The four sums and differences for their outer pairs appear at `0x00201d42..0x00201d4c` and `0x00201da4..0x00201db4`: A=v1+v4, B=v1−v4, C=v2+v3 and D=v2−v3.

Two other complex coefficients come from the **generated** array reached through transform state +0x108. E1 is `twiddle[48]`, loaded as words `+0x180/+0x184` at `0x00201a48/0x00201a52`. E2 is `twiddle[96]`, loaded as `+0x300/+0x304` at `0x00201a56/0x00201a5c`. These are distinct from the twiddle-zero complex pair used just before the sums. The code stashes E1.re, E1.im, E2.re and E2.im at stack offsets +0x10, +0x14, +0x40 and +4 respectively (`0x00201a5a/0x00201a6c/0x00201a84/0x00201a86`).

## Centers, skew, then output stores

The center of outputs 1 and 4 uses the **real** coefficient of E1 on A and of E2 on C. The center of outputs 2 and 3 uses those coefficients in opposite order. The base v0 is added componentwise to both centers. These scalar multiply and add sequences are at `0x00201dd2..0x00201e30` and `0x00201e60..0x00201ee8`.

The skews use the **imaginary** coefficients and the differences B and D. The machine extracts a rounded word from each signed scalar product, then adds, subtracts or negates the resulting words (`0x00201e34..0x00201e5c/0x00201eba..0x00201f36`). In particular, negating a rounded word afterward is not the same operation as negating its full product before rounding: H of +½ is 1, but H of −½ is 0. Additions and subtractions between rounded words wrap modulo 2³². This is different from the one-bias complex multiplication used while preparing v1 through v4.

C-like reconstruction, with H retaining the exact Q31 word and integer operation grouping shown:

```c
// H(a*b) rounds one signed product by adding 0x40000000,
// then selects bits 31..62. All word additions/subtractions wrap.
A = add32(v[1], v[4]);  B = sub32(v[1], v[4]);
C = add32(v[2], v[3]);  D = sub32(v[2], v[3]);

F.re = add32(v[0].re, H(A.re*E1.re), H(C.re*E2.re));
F.im = add32(v[0].im, H(A.im*E1.re), H(C.im*E2.re));
G.re = add32(v[0].re, H(A.re*E2.re), H(C.re*E1.re));
G.im = add32(v[0].im, H(A.im*E2.re), H(C.im*E1.re));

P.re = neg32(add32(H(B.im*E1.im), H(D.im*E2.im)));
P.im = add32(H(B.re*E1.im), H(D.re*E2.im));
Q.re = sub32(H(D.im*E1.im), H(B.im*E2.im));
Q.im = sub32(H(B.re*E2.im), H(D.re*E1.im));

Y[0] = add32(v[0], A, C);
Y[1] = add32(F, P);  Y[4] = sub32(F, P);
Y[2] = add32(G, Q);  Y[3] = sub32(G, Q);
```

The four output pairs go to the following byte offsets from the current scratch base. The code interleaves their stores; the table gives their final slots, not a second output permutation.

| Local output | Pair offset | Real and imaginary stores |
| --- | --- | --- |
| Y1 | `0x578` | `0x00201f62/0x00201f66` |
| Y2 | `0x580` | `0x00201f4e/0x00201f5e` |
| Y3 | `0x588` | `0x00201f6a/0x00201f6e` |
| Y4 | `0x590` | `0x00201f3c/0x00201f46` |

For a host-only example, let the prepared pairs be **[(2,−1), (5,3), (−2,6), (0,2), (1,−4)]**, and use synthetic Q31 E1=(0.5,−0.5) and E2=(0.25,−0.25). The centers are (5,1) and (3,3); the skews are (4,−1) and (0,−2). The exact local output in order is **[(6,6), (9,0), (3,1), (3,5), (1,2)]**. In the skew calculation, H(B.im × E1.im)=−3 contributes +3 after negation, whereas H(−B.im × E1.im) would give +4. The example uses explicit synthetic coefficients, not claimed firmware values.

## The checked 240-pair chain

The [ordinary synthesis rotations](cp8-synthesis-rotations.md) feed the transform; inside the 240 case the [radix-5 gather and rounded input preparation](cp8-radix5-input-normalization.md) and this symmetric output step precede the [radix-3 combination](cp8-radix3-combination.md) and [two radix-4 merges](cp8-radix4-final-combination.md). The same synthesis worker then performs its working scale reversal, post-rotation and [windowed overlap](cp8-overlap-reconstruction.md). The [twiddle builder](cp8-dsp-code.md#rotations-window-and-overlap) and its input phases are documented separately. These accounts do not regenerate exact sine/cosine implementation results for every supported geometry, establish which size is selected on hardware, or describe every function or byte of the firmware.

No new annotations or roots are added. The [checker](../analysis/verify_cp8_radix5_symmetric_outputs.py) pins the stock image, instruction and store witnesses and host arithmetic without running firmware.

```sh
python3 -B analysis/verify_cp8_radix5_symmetric_outputs.py unpacked.bin
```

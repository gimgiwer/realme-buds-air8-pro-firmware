# Main XIP EQ: type-9 and type-10 shelf coefficients

English | [Русский](xip-type9-type10-eq-coefficients.ru.md) · [Type 8](xip-type8-eq-coefficients.md) · [Call EQ presets](xip-call-playback-eq-template.md) · [Sensor shelves](sensor-biquad-peak-and-shelves.md)

## Distinct branches, not stock selections

The Main XIP coefficient builder at `0x0c0e13c4` receives the destination, integer design rate and frequency, type, binary32 gain and Q. Its [existing bounded table](xip-audio-state-islands.md#adjacent-ordinary-playback-eq) subtracts 2 from the type and admits indices through 8 at `0x0c0e13c6` and `0x0c0e13de..0x0c0e13e4`. Entry 7 (file `0x0c93f6`, halfword `0x027a`) selects type 9 at `0x0c0e18dc`. Entry 8 (file `0x0c93f8`, halfword `0x0009`) selects type 10 at `0x0c0e13fa`, the code immediately after the table. These are compiled options, not selections in the two stock call templates, whose populated rows between them contain only types 2, 3 and 8.

Both branches form the angle `2πf/F` as a binary32 multiply followed by a division; call the existing sine wrapper `0x0c1b2fb0` and cosine wrapper `0x0c1b2f28`; and use the same gain-to-amplitude bit approximation explained for type 8. Its positive float result is **A**, not the ideal exact power or a measured level. The shelf term uses `h = R(R(0.5*S)/Q)`, then `R(h+h)` and `R(sqrt(A))` as separate FMA operands. It does not first round a product of those two values before adding or subtracting it from 1.

## Ordered finite arithmetic

Let `R` round to binary32, `FMA(x,y,z)` compute one fused product-plus-add with a single rounding, and `S` and `C` be the native sine and cosine results. Type 9's arithmetic follows `0x0c0e197a..0x0c0e19f6`; type 10's follows `0x0c0e1494..0x0c0e1510`:

```text
L = R(A - 1); J = R(1 - A); P = R(A + 1)
W = R(h + h); B = R(sqrt(A))
Tplus = FMA(B,W,1); Tminus = FMA(-B,W,1)
p = FMA(L,C,A); m = FMA(J,C,A)
U = FMA(C,P,L); V = FMA(-C,P,L)

type 9:
    r = R(1 / R(p + Tplus))
    a1 = R(R(-2 * U) * r)
    a2 = R(R(p + Tminus) * r)
    b0 = R(R(R(m + Tplus) * r) * A)
    b1 = R(R(R(A + A) * V) * r)
    b2 = R(R(R(m + Tminus) * r) * A)
type 10:
    r = R(1 / R(m + Tplus))
    a1 = R(R(V + V) * r)
    a2 = R(R(m + Tminus) * r)
    b0 = R(R(R(p + Tplus) * A) * r)
    b1 = R(R(R(-2 * A) * U) * r)
    b2 = R(R(R(p + Tminus) * A) * r)
```

The two types swap **p** and **m** and use different middle terms; both round **one** reciprocal and multiply by it. Type 9 applies A to b0/b2 **after** multiplying by the reciprocal; type 10 applies A **before** it. This differs in operation ordering from the Sensor types with the same numbers, which use their own intermediate and denominator divisions. A mathematical rewrite to separate divisions or to exchange those two multiplies is not bit-equivalent.

The stores at `0x0c0e19fa..0x0c0e1a0a` and `0x0c0e1514..0x0c0e1524` place `[a1,a2,b0,b1,b2]` in increasing address order. Through the common tail `0x0c0e1528..0x0c0e1534` the [existing state clear](xip-type8-eq-coefficients.md#amplitude-bits-and-filter-coefficients) receives count 1 and clears the three words after these coefficients; it does not change their signs. In the ideal transfer with denominator `1+a1*z^-1+a2*z^-2`, type 9 is a low shelf (DC gain A², Nyquist 1); type 10 is a high shelf (DC 1, Nyquist A²). The arithmetic and these ideal endpoints say nothing about whether either branch runs during stock listening.

## Synthetic checks

For F=48,000 and Q=0.75, these are binary32 scratch words from the model with the already verified native angle reduction and trig polynomials, not measurements:

| f (Hz) | g (dB) | Type | Angle | A | Scratch: a1 a2 b0 b1 b2 |
|---:|---:|---:|---|---|---|
| 2,000 | +6 | 9 | `3e860a92` | `3fb4ce40` | `bfd9fcf9 3f3ecef4 3f88123c bfd74afe 3f340e73` |
| 2,000 | +6 | 10 | `3e860a92` | `3fb4ce40` | `bfca85c7 3f29604d 3ff03f34 c04c92fa 3fb3111f` |
| 2,000 | −6 | 9 | `3e860a92` | `3f353c40` | `bfca85dc 3f296067 3f70d0c8 bfcd0ee4 3f337d8e` |
| 2,000 | −6 | 10 | `3e860a92` | `3f353c40` | `bfd9fceb 3f3ecedf 3f086559 bf57ce95 3eb47c8a` |
| 8,000 | +6 | 9 | `3f860a92` | `3fb4ce40` | `bf4faa8a 3e9fe5da 3fa21dec bf0fd3d5 3e971b93` |
| 8,000 | +6 | 10 | `3f860a92` | `3fb4ce40` | `bee31e7b 3e6e9d87 3fc9a61c bfa393a7 3efbe674` |
| 2,000 | 0 | both | `3e860a92` | `3f800000` | `bfd2e393 3f34a819 3f800000 bfd2e393 3f34a819` |

For type 9 at 2,000 Hz/−6 dB, swapping the scale multiplications changes b2 from `3f337d8e` to `3f337d8f`. For type 10 at 2,000 Hz/+6 dB, either swapping those multiplies or replacing the final reciprocal multiply by division changes b2 from `3fb3111f` to `3fb31120`. For type 9 at 8,000 Hz/+6 dB, replacing reciprocal multiplication by a division changes b0 from `3fa21dec` to `3fa21ded`.

## Verification

The code, dispatch rows and numerical pools used here already have a byte classification. This report does not add a byte range or infer use from adjacency.

```sh
python3 analysis/verify_xip_type9_type10_eq_coefficients.py unpacked.bin
```

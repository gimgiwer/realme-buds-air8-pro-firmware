# RAM2: The Shared Base-10 Power Core

English | [Русский](ram2-base10-power-core.ru.md) · [CP6 spectral gain caller](cp6-spectral-scale-reconstruction.md) · [CP0 setup caller](cp0-voice-setup-scalar-maps.md)

Stock **1.1.0.90**. CP6 spectral scaling calls `0x002ba0ec` at `0x00206c20` with base 10 and exponent divided by 28. Separately, CP0 setup calls `0x002081d4` at `0x002068ec` after division by 20; that veneer branches to the same wrapper. Its call at `0x002ba0fa` reaches the RAM2 core `0x002ba22c`. This reconstructs the ordinary **base 10, modest finite non-special exponent, normal result** path. It does not characterize other bases, special numeric inputs, wrapper status behavior or on-device results. The names below are descriptive.

## Split logarithm

The word for 10 splits into exponent k=3 and normalized mantissa u=1.25. Its mantissa bits pass the lower mantissa bound `0x001cc471` and do not exceed `0x005db3d6`, so the core takes the 1.5-centered branch at `0x002ba7a0`. It constructs a high denominator term and a correction rather than rounding all the work into one log2 result. The following is the ordered arithmetic at `0x002ba5c2..0x002ba6e8`. **chop12** clears the low 12 bits of the binary32 word; **horner32** starts with its first coefficient and folds each subsequent coefficient with one FMA. All other arithmetic steps are individually rounded to nearest binary32, ties to even. The integer bit synthesis for DH is marked explicitly.

```text
# RN32 arithmetic unless explicitly FMA32 or raw-word operations.
u, c, k = 1.25, 1.5, 3
DH = from_bits(((bits(u) >> 1) | 0x20000000) + 0x40000 + 0x200000)
DL = u - (DH - c)
D = u - c
I = 1 / (u + c)
S = D * I
SH = chop12(S)
SL = FMA32(-SH, DL, FMA32(-SH, DH, D)) * I
V = S * S
P = horner32(V, L6, L5, L4, L3, L2, L1)
R = FMA32(V * V, P, (S + SH) * SL)
TH = chop12(FMA32(SH, SH, 3) + R)
TL = R - FMA32(-SH, SH, TH - 3)
PL = FMA32(SL, TH, TL * S)
PH = chop12(FMA32(SH, TH, PL))
PL = PL - FMA32(-SH, TH, PH)
ZL = FMA32(PH, cpL, PL * cp) + dpL
LH = chop12((FMA32(PH, cpH, ZL) + dpH) + k)
LL = ZL - FMA32(-PH, cpH, (LH - k) - dpH)
```

The six L words in order **L6 through L1** are `0x3e53f142 0x3e6c3255 0x3e8ba305 0x3eaaaaab 0x3edb6db7 0x3f19999a`; **cp, cpL, cpH** are `0x3f76384f 0x369dc3a0 0x3f763800`; **dpH, dpL** are `0x3f15c000 0x35d1cfdc`. For this base, DH/DL are `0x3ff40000`/`0x3f580000`, and the final LH/LL pair is `0x40549000`/`0x3a2784bd`. Their sum approximates log₂(10), but the exponent product consumes the two terms separately.

## Exponent reduction and reconstruction

At `0x002ba33e..0x002ba374` the core clears the low 12 exponent bits for the high product and computes the low product separately. Its leading sum T selects exponent reduction only when `abs(T) > 0.5` (`0x002ba392..0x002ba396`). For the checked modest terms, the integer bit calculation at `0x002ba702..0x002ba742` is equivalent to rounding T to the nearest integer, ties away from zero, then subtracting that signed value from **PH** before rebuilding the reduced high and low terms. It does not round the finished gain to an integer. The final normal result is rescaled by adding **n×2²³ to the binary32 word**, not by multiplying by a live scale factor (`0x002ba43e..0x002ba450`).

```text
EH = chop12(e)
PH = LH * EH
PL = FMA32(e - EH, LH, LL * e)
T = PH + PL
n = nearest_int_from_bits(T) if abs(T) > 0.5 else 0
PH = PH - n
R = PH + PL
RH = chop12(R)
RL = PL - (RH - PH)
U = FMA32(RL, ln2, RH * ln2_delta)
Z = FMA32(RH, ln2H, U)
C = U - FMA32(-RH, ln2H, Z)
ZZ = Z * Z
P = horner32(ZZ, P5, P4, P3, P2, P1)
J = FMA32(-P, ZZ, Z)
correction = FMA32(Z, C, C)
B = 1 - ((((Z * J) / (J - 2)) - correction) - Z)
return from_bits(bits(B) + n * 2^23)
```

**ln2_delta, ln2, ln2H** are `0x35bfbe8c 0x3f317218 0x3f317200`; the five words **P5 through P1** are `0x3331bb4c 0xb5ddea0e 0x388ab355 0xbb360b61 0x3e2aaaab`. The polynomial, its correction C, and the final division are distinct binary32 steps in `0x002ba3d2..0x002ba43a`.

## Independent ideal comparison

The left input is synthetic and rounded to binary32 before the call. “Staged result” is the static reconstruction of the stored arithmetic, not execution of stock firmware. “Ideal result” rounds a high-precision mathematical 10^e for that same input. Positive 1/8 and negative 19/28 expose one-word differences, so neither the algebraic formula nor host pow alone is a bit-exact substitute.

| Synthetic e | Input word | n | Reduced T word | Staged result | Ideal result |
| --- | --- | ---: | --- | --- | --- |
| 1/8 | `0x3e000000` | 0 | `0x3ed49a78` | `0x3faab0d4` | `0x3faab0d5` |
| −1/8 | `0xbe000000` | 0 | `0xbed49a78` | `0x3f3ff911` | `0x3f3ff911` |
| 1/4 | `0x3e800000` | 1 | `0xbe2d961f` | `0x3fe39ea9` | `0x3fe39ea9` |
| −1/4 | `0xbe800000` | −1 | `0x3e2d961f` | `0x3f0ff59a` | `0x3f0ff59a` |
| 19/28 | `0x3f2db6db` | 2 | `0x3e8221f8` | `0x4098a89c` | `0x4098a89c` |
| −19/28 | `0xbf2db6db` | −2 | `0xbe8221f8` | `0x3e56a61a` | `0x3e56a61b` |

## Checked file spans

| Half-open unpacked range | Direct use |
| --- | --- |
| `[0x00bfd4,0x00bff4)` | Exponential reconstruction words. |
| `[0x00c254,0x00c25c)` | Two mantissa interval bounds. |
| `[0x00c260,0x00c290)` | Split logarithm coefficients, low-bit and mantissa masks, and signed-path magnitude comparison word. |
| `[0x00c298,0x00c2a0)` | Split constants at the 1.5 center. |

These add **96 typed literal bytes**. The separately witnessed core entry `0x200ba22c` adds **1,390 instruction-candidate bytes** in the RAM2 load view; the wrapper is not a new root. Candidates are not a claim that every branch was reconstructed. Adjacent words without a direct use in this reconstruction remain outside these classifications. Run the [read-only verifier](../analysis/verify_ram2_base10_power_core.py):

```sh
python3 analysis/verify_ram2_base10_power_core.py unpacked.bin
```

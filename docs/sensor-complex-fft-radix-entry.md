# Sensor complex FFT entry stages: radix 2, 4 and 8

English | [Русский](sensor-complex-fft-radix-entry.ru.md) · [Real FFT layout](sensor-real-fft-forward-layout.md) · [Ordered output swaps](sensor-fft-permutation.md) · [FFT tables](sensor-tables.md#fft-descriptors-permutation-and-coefficients)

The forward real FFT in stock **1.1.0.90** uses half-length complex transforms. The three stored lengths all reach the same 64-complex radix-8 worker, but the 128- and 256-complex cases first combine respectively two and four contiguous sections. These are local memory and arithmetic stages, not three different audio modes. The formulas below describe their finite mathematical values and positions; they do not claim a bit-exact port of every binary32 addition and FMA.

See also: [Sensor radix-8 arithmetic and fused products](sensor-complex-fft-radix8-butterfly.md).

## The three routes

At `0x00540fdc..0x00540ff0` the forward caller reads the descriptor's halfword complex size `M`. Index `k` in the working buffer means two adjacent binary32 words, real then imaginary, so 64 complex values occupy 512 bytes. The table pointer copied into the descriptor is at `+4`; its pair `T_M[k]=(c_k,s_k)` is stored as cosine then sine **without negation**, representing the forward multiplier `W_M[k]=c_k-i s_k`.

| Complex length `M` | First stage | Calls into `0x00540168` | Worker coefficient factor |
|---:|---|---|---:|
| 64 | Direct, `0x0054105c` | One section beginning at complex index 0 | 1 |
| 128 | Radix 2, `0x0054070c` | Sections at 0 and 64; `0x0054087a` plus tail `0x00540890` | 2 |
| 256 | Radix 4, `0x00540894` | Sections at 0, 64, 128 and 192; `0x00540cfa` / `0x00540d08` / `0x00540d14` plus tail `0x00540d2a` | 4 |

The two wrappers pass length 64 and retain the original table pointer on **every** call. They do not replace it with a pointer to the 64-entry table; the factor chooses the equivalent grid in the wider table. After the worker, the forward caller reaches the [separate ordered swap pass](sensor-fft-permutation.md) at `0x00541072`, then the real split described in the [real FFT layout](sensor-real-fft-forward-layout.md).

## Radix 2: two halves, two pairs per region

For each `0 ≤ j < 64`, load `a=X[j]` and `b=X[j+64]`. Write `a+b` back in the first half and `(a-b)W_{128}[j]` in the second. The loop beginning at `0x00540746` handles indices `2g,2g+1` and their companions `2g+32,2g+33`, `g=0..15`. The companion rotates by an extra quarter turn, using the same two loaded pairs instead of fetching `T_{128}[j+32]`. The stored table confirms `T_{128}[j+32]=(-s_j,c_j)` numerically for all 32 such pairs (ignoring the sign of zero).

The ordinary product at `0x005407fa..0x00540812` precomputes the imaginary-difference times sine for the real result and the negative real-difference times sine for the imaginary result, then adds the corresponding cosine product with FMA. The companion subtraction takes its differences in the other operand order at `0x005407ca..0x005407da`; the stores at `0x0054081a..0x00540826` still implement the quarter-turn formula above. With `a=2+3i, b=-1+4i`, the synthetic lower output is `1+7i`; the upper output is `3-i` at `j=0` and `-1-3i` at `j=32` for the same pair of inputs.

## Radix 4: four quarters and reflected index pairs

For each `j`, load `a,b,c,d` at `j,j+64,j+128,j+192`. Define `A=a+c, B=b+d, C=a-c, D=b-d`; the four destination quarters in order receive:

```text
quarter 0: (A + B)
quarter 1: (C - i*D) * W256[j]
quarter 2: (A - B)   * W256[2*j]
quarter 3: (C + i*D) * W256[3*j]
```

The block `0x005408a2..0x0054098c` handles `j=0` without a twiddle multiply. The loop `0x005409c6..0x00540bba` handles `j=1..31` paired with `64-j`. Forward pointers move `+8` bytes, reflected pointers `-8` bytes, and the three coefficient pointers advance by 8, 16 and 24 bytes. If `(c,s)=T_{256}[p j]`, the complementary pairs `T_{256}[p*(64-j)]` are `(s,c)`, `(-c,s)`, and `(-s,-c)` for `p=1,2,3` respectively. Those are rearrangements of the values already loaded, not independent table reads. The middle index `j=32` is handled separately at `0x00540bfe`, using its three actual coefficient pairs.

For the synthetic tuple `2+3i,-1+4i,5-2i,3+i`, the `j=0` outputs are `9+6i,9i,5-4i,-6+i`. Reusing this tuple at `j=1,32,63`, quarter 1 is approximately `0.220871+8.997289i, 6.363961+6.363961i, 8.997289+0.220871i` respectively when calculated with the stored coefficient pairs and without intermediate binary32 rounding.

## Shared radix-8 geometry

The worker divides its section length by eight at `0x0054018c`. With length 64, its first stage combines eight complex lanes spaced **eight complex positions** apart: `j+8p`, `j,p=0..7` relative to a section base. The `j=0` path at `0x005401ec` needs no coefficient-table phase. The `j=1..7` path at `0x005403ec..0x0054047c` fetches the seven nonzero branch pairs from table indices `f j, 2 f j, …, 7 f j`, where `f` is the caller's factor. In the stated lengths all of these stored pairs coincide across the three tables at the equivalent grid points, not merely approximately. The loop at `0x005406b8..0x005406fe` then changes the execution span from 64 to 8 and multiplies the factor by eight. The final pass processes eight contiguous groups of eight on the zero-phase path before the return at `0x00540700`.

As one local sign check, a single unit real input on lane `p=1` for the zero-phase group gives the radix-8 row `1, t-it, -i, -t-it, -1, -t+it, i, t+it`, where `t` is the stored approximation to `√(1/2)`. These are positions within the butterfly, before the final [output swaps](sensor-fft-permutation.md).

## Checked file span

The four bytes `[0x1c932c,0x1c9330)` are literal `0x3f3504f3` (binary32 approximately 0.7071067691), read from `0x0054048c` at `0x00540176`. The branch at `0x00540488` skips the literal and reaches `0x00540490`. The cosine/sine arrays at `0x1e1eec`, `0x1e12ec`, and `0x1e16ec` were already mapped. No new instruction roots are claimed.

The [offline checker](../analysis/verify_sensor_complex_fft_radix_entry.py) checks the pinned image, entry and arithmetic witnesses, table geometry and synthetic examples without executing firmware.

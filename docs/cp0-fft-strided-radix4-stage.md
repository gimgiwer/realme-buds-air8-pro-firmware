# CP0 FFT: Both Strided Radix-4 Stages

English | [Русский](cp0-fft-strided-radix4-stage.ru.md) · [First adjacent radix-4 stage](cp0-fft-first-radix4-stage.md) · [Real-bin fold](cp0-real-fft-mirror-fold.md)

Stock **1.1.0.90**. After the first adjacent complex stage, both CP0 real FFT directions call the same strided complex leaf `0x002036b0` with **l=8 then l=32** for effective N=256 and N=512. Unlike the preceding adjacent stage, each butterfly combines pairs from four separated parts of a group. This covers the ordinary positive-stride leaf, not the final radix-2/radix-4 tail.

See also: [CP0 FFT: complete forward and inverse host replay](cp0-real-fft-forward-inverse.md).

## Arguments and complete scratch traversal

The forward call is at `0x00203f00`, the inverse at `0x002040d0`. In each call r0=N (a count of 32-bit words), r1=l (word stride), r2=scratch, and r3=w, the first generated weight row. The next l comes from the initialized value 32; a separate progression variable is multiplied by four. The comparisons at `0x00203f0a..0x00203f0e` and `0x002040d8..0x002040dc` take the next pass at N=256/512 but do not call this leaf with l=128 for either admitted size.

Each group spans **4l words**. Its inner offsets run over the even words **0 through l−2**. From each starting offset i, the four pairs start at i, i+l, i+2l and i+3l. All four outputs return to those same locations. When l=8, the pair starts are eight words (32 bytes) apart; when l=32, they are 32 words (128 bytes) apart. Every scratch word is read by one butterfly in each pass.

| N | l | Groups | Butterflies per group | Highest weight slot read |
| ---: | ---: | ---: | ---: | ---: |
| 256 | 8 | 8 | 4 | 15 |
| 256 | 32 | 2 | 16 | 2 |
| 512 | 8 | 16 | 4 | 31 |
| 512 | 32 | 4 | 16 | 7 |

## Same arithmetic, now spaced across groups

B4, rot, rot3 and the first block's special half are defined in the [adjacent-stage analysis](cp0-fft-first-radix4-stage.md). Ordinary operations round to binary32; rot performs a separately rounded leading product and a fused sum. Here **all** butterflies of group 0 use the plain B4. **All** of group 1 use the special half with w[2]. This is not alternating the schedule on each adjacent sample pair.

```text
for g in 0 .. N/(4*l)-1:
    for j in 0, 2, ..., l-2:
        i = 4*l*g + j
        p = load_pairs(i, i+l, i+2*l, i+3*l)
        if g == 0:
            y = B4(p)
        elif g == 1:
            y = special_half(p, w[2])
        else:
            t = floor(g/2)
            a,b = w[2*t], w[2*t+1]
            c,s,d,e = w[4*t], w[4*t+1], w[4*t+2], w[4*t+3]
            y0,y1,y2,y3 = B4(p)
            if g is even:
                y = (y0, rot(y1,c,s), rot(y2,a,b), rot(y3,rot3(c,s,b32(2*b))))
            else:
                y = (y0, rot(y1,d,e), rot(y2,-b,a), rot(y3,rot3(d,e,b32(2*a))))
        store_pairs(i, i+l, i+2*l, i+3*l, y)
```

The plain branch is at `0x002036f4..0x00203790`; its next group loads w[2] at `0x00203796` and applies the special products at `0x00203828..0x00203834`. The branch at `0x00203870..0x00203878` returns immediately after those two groups if N≤8l. This is the reason N=256, l=32 has **no weighted groups**, not an empty second pass.

For later groups the two weight cursors advance by **8 and 16 bytes per group pair** at `0x00203ad6..0x00203ada`. In each pair the first group's derived rotation uses twice the imaginary component b of its middle weight; the second uses twice a before negating b for the middle rotation. Their FMA witnesses are `0x002038c8..0x002038cc` and `0x002039de..0x002039e8` respectively. The second group's weights (−b,a) mean its middle output starts with separately rounded **−a×Y2.im** and **a×Y2.re**; it then subtracts the respective b products in fused operations. This is the same sign distinction as the adjacent stage, not a second independent weight row.

## Synthetic chain from the first stage

The verifier takes the [same declared synthetic input and weight rule](cp0-fft-first-radix4-stage.md), runs the ordinary first-stage model, then applies these two strided stages in order. SHA-256 covers all result words packed little-endian. The alternate deliberately splits the modeled FMAs **only in the named stage**.

| N | SHA-256 after l=8 | SHA-256 after l=32 | Changed words if l=8 / l=32 is split independently |
| ---: | --- | --- | ---: |
| 256 | `a548b27c9b9fdec2024675e3ffb4d1dffc488cfa009bd3408beee308ea15e716` | `b33b12c6297abb680841ab063cd91db1c48d86e261a7d45aa68d187541a88020` | 33 / 0 |
| 512 | `c859595a10dd5dd5774fc8d17ca471fdac505ddc1cb13381d400d6ed55eacaf9` | `0678bc153eb05afd6c5071d3b274cfb5f573f76100cb572a1090ff5be689f18b` | 81 / 47 |

At N=256 after l=8, scratch word 72 is **`0x3f20c469`**, not **`0x3f20c46a`** from the split alternative. At N=512 after l=32, word 294 is **`0xbfe93507`**, not **`0xbfe93508`**. Splitting both strided stages changes 42 or 140 final words because errors from the first can propagate. This is a finite host reconstruction, not a run of the firmware or the complete FFT.

The **1,088 bytes** at `[0x0207d8,0x020c18)` were already instruction candidates. No new data annotations or entry points. Run the [read-only static verifier](../analysis/verify_cp0_fft_strided_radix4_stage.py):

```sh
python3 analysis/verify_cp0_fft_strided_radix4_stage.py unpacked.bin
```

# Main RAM2: finite binary64 sine argument reduction

English | [Русский](ram2-f64-medium-angle-reduction.ru.md) · [Reduction tables](ram2-final-audio.md) · [CP8 sine caller](cp8-window-coefficient-quantization.md)

The stock **1.1.0.90** double-precision sine path can call the RAM2 reducer at `0x002c0a88` through the veneer at `0x0c1b5da0` from `0x0c1b2eae`. It returns an integer multiple n and writes **two** binary64 words, y0 and y1, to represent the reduced remainder of x−nπ/2. This page covers the finite small, near and medium arithmetic, not the large-argument convolution, sine kernel accuracy, a firmware execution, or a negotiated playback mode.

See also: [RAM2 sine and cosine polynomial kernels](ram2-f64-trig-kernels.md).

## Small and near arguments

The first comparison uses the **absolute high 32 bits** of x, not a full binary64 comparison. At or below `0x3fe921fb` it returns n=0, y0=x and y1=+0 (`0x002c0a90..0x002c0aa0/0x002c0bbc..0x002c0bc8`). The next gate, up to high word `0x4002d97b`, takes the near reduction by one multiple. The split constants `P1`, `T1`, `P2` and `T2` are read from the inline pools. For a positive near argument it forms `z=x−P1`, writes `y0=z−T1` and `y1=(z−y0)−T1`, and returns n=1. If its absolute high word equals **`0x3ff921fb`**, it instead subtracts another high split P2 from z and uses the smaller tail T2 (`0x002c0ab4..0x002c0af4/0x002c0bec..0x002c0c20`). For negative near arguments the corresponding split terms are **added** and n is −1 (`0x002c0e2e..0x002c0e98`). Equality to that high word is not equality to π/2 as a double.

## Medium arguments and compensated tails

Up to absolute high word `0x413921fb`, the medium branch takes **t=abs(x)** and computes **n=trunc(t×I+0.5)**, where I is the stored binary64 approximation of 2/π (`0x002c0c30..0x002c0c56`). The multiply and add are separate binary64 operations. In particular this positive rounding step is a truncating integer conversion after adding one-half, not the floor routine used by another audio path. The branch converts n back to binary64 for the following products.

The first estimate is **r=t−n×P1, w=n×T1, y0=r−w** (`0x002c0c62..0x002c0c8e`). When n≤31 and the stored high-word comparison at index n−1 differs from the absolute input high word, this estimate is used without the exponent check. Otherwise (`0x002c0c92..0x002c0ca4`) the reducer tests the difference between the exponent fields of t and y0. If that difference is greater than **16**, it performs a second reduction with the compensated split below. If the exponent difference after that second reduction is greater than **49**, it repeats the step with a third split. The correction tests are at `0x002c0cfc..0x002c0d1a` and `0x002c0d80..0x002c0d8e`. They compare exponents, not byte counts, radians or iteration limits.

```text
# One compensated refinement, each operation rounded to binary64.
t0 = r
u = n * next_high
r = t0 - u
w = n * next_tail - ((t0 - r) - u)
y0 = r - w
```

The refinements read P2/T2 at `0x002c0d1c/0x002c0d5a` and P3/T3 at `0x002c0d90/0x002c0dca`. At the common output it saves y0 and writes **y1=(r−y0)−w**, retaining the low residual rather than dropping it. For negative x, all three returned quantities change sign (`0x002c0df4..0x002c0e24`).

For finite host examples based on binary64 inputs, 3.0 gives n=2 and uses the first split only; the nearest binary64 value to π plus 2⁻²² uses the second split; the nearest binary64 value to π uses the third. For that last input, the reconstructed two words are **`0xbca1a62633145c07`** and **`0x392f1976b7ed8fc0`**. Changing the sign of that input gives n=−2 and negates both words. These are arithmetic examples, not runtime samples.

## Checked file spans

Three spans add **108 bytes** of directly read scalars. The existing multiple-angle table and the large-argument literals are not counted here.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x012738, 0x012770)` | Near/medium P1, T1, P2, T2, I and four high-word cutoffs. |
| `[0x01277c, 0x012784)` | High word for 0.5 and pointer to the compared multiple-angle table. |
| `[0x012930, 0x01295c)` | Additional T1/P2/T2 copies, near high-word test and the third split P3/T3. |

Run `python3 -B analysis/verify_ram2_f64_medium_angle_reduction.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram2_f64_medium_angle_reduction.py) pins the stock image and witnesses these branches and binary64 arithmetic with finite host examples.

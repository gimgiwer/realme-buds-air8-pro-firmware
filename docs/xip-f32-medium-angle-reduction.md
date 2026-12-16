# XIP finite binary32 angle reduction before EQ trigonometry

[Русская версия](xip-f32-medium-angle-reduction.ru.md)

The stock 1.1.0.90 [binary32 sine and cosine wrappers](xip-f32-eq-trig-kernels.md) call the same XIP reducer at `0x0c1b303c`. It returns a signed quadrant `n` and two binary32 words `y0,y1` approximating the remainder after subtracting `n·π/2`. This page describes the normal finite direct, near and medium paths, not the separate large-argument work or the [binary64 reducer](ram2-f64-medium-angle-reduction.md). The host examples are calculations from static instructions, not observed EQ operation.

See also: [Dynamic EQ type 8: all five coefficients](xip-type8-eq-coefficients.md).

## Direct and near paths

The wrappers call the reducer at `0x0c1b2f48` and `0x0c1b2fd0`. Inside it, let `I` be the binary32 bit word of the angle `x` with the sign bit cleared. At `I <= 0x3f490fd8` the reducer returns `n=0`, copies `x` and writes positive zero to the second word (`0x0c1b3122..0x0c1b312a`). This is the reducer's own direct branch; the ordinary sine and cosine wrappers take their own direct branch for the same cutoff instead of calling it.

Through `I <= 0x4016cbe3` after that first branch, the result quadrant is `s = +1` for positive or `−1` for negative input. The first term is `r = RN32(x−s*P1)` using the exact stored `P1`. Normally `w=s*T1`; if `(I & ~0xf) == 0x3fc90fd0`, the code also subtracts `s*P2` from `r` and uses `w=s*T2` instead. `y0=RN32(r−w)` and `y1=RN32(RN32(r−y0)−w)`. The native positive and negative paths implement subtraction and addition respectively (`0x0c1b305a..0x0c1b3088`, `0x0c1b3140..0x0c1b314e`, `0x0c1b3236..0x0c1b326c`). This is a match of the **four lowest bits cleared**, not a comparison for exact equality to π/2.

## Medium quadrant and cancellation checks

The next ordinary branch is selected through `I <= 0x43490f80` (`0x0c1b3090..0x0c1b3094`). At `0x0c1b3150` it calls the XIP veneer `0x0c1b6210`. That veneer loads the Thumb pointer `0x002ba0c1`; the RAM2 routine clears the binary32 sign bit and returns (`0x002ba0c0..0x002ba0cc`). No numeric rounding is involved in that magnitude operation.

`RN32` below means one binary32 rounding, and `FMA(a,b,c)` means one rounding of `a*b+c`. `exp32` extracts the unsigned eight-bit exponent field without interpreting its bias. The medium path uses **one fused operation before truncating** the positive quadrant estimate (`0x0c1b3160..0x0c1b3176`). The first tail product is a separate multiply. At `0x0c1b3184..0x0c1b3192`, `n <= 31` uses the already documented [32-entry array](ram2-final-audio.md) at `0x0180bc`, indexed by `n−1`. A mismatch with `I & ~0xff` skips the cancellation tests; `n > 31` skips the table read and enters the exponent test directly. The second and third passes require exponent drops strictly greater than 8 and 25 respectively (`0x0c1b31c2..0x0c1b3208`).

```text
t = abs(x)
n = trunc_i32(FMA(t, INV, 0.5))
r = FMA(-n, P1, t); w = RN32(n*T1)
y0 = RN32(r-w)
if (n > 31 or (I & ~0xff) == table[n-1]) and exp32(x)-exp32(y0) > 8:
    r,w = refine(r, n, P2, T2); y0 = RN32(r-w)
    if exp32(x)-exp32(y0) > 25:
        r,w = refine(r, n, P3, T3); y0 = RN32(r-w)
y1 = RN32(RN32(r-y0)-w)
return sign(x)*n, sign(x)*y0, sign(x)*y1

refine(r,n,p,t):
    h = FMA(-n,p,r)
    e = FMA(-n,p,RN32(r-h))
    return h, FMA(n,t,-e)
```

The refinement steps keep a separate residual `e` before computing the new tail. Both write back to the same pair; the latter path does not repurpose the first word as a third result (`0x0c1b31e4..0x0c1b3212`, `0x0c1b3224..0x0c1b3234`). The final stores restore the sign of **both** words and negate the quadrant for a negative input (`0x0c1b3194..0x0c1b31bc`).

| Term | Exact binary32 word | Term | Exact binary32 word |
| --- | --- | --- | --- |
| `P1` | `0x3fc90f80` | `T1` | `0x37354443` |
| `P2` | `0x37354400` | `T2` | `0x2e85a308` |
| `P3` | `0x2e85a300` | `T3` | `0x248d3132` |
| `INV` | `0x3f22f984` | | |

## Host examples

Here “passes” counts the number of split stages actually selected, not the caller's quadrant. The binary32 π example reaches exponent drop exactly 25 after its second pass, so it does not enter the third. The `0x4242c28f` example drops 13 exponent positions but has a table mismatch, so it stops after one pass. The `0x42500000` example skips the table and has an exponent drop exactly 8, so it also stops after one pass.

| Input word | `n` | `y0` word | `y1` word | Passes |
| --- | ---: | --- | --- | ---: |
| `0x3fc90fdb` | 1 | `0x333bbd2e` | `0x26f80000` | 2 |
| `0xbfc90fdb` | −1 | `0xb33bbd2e` | `0xa6f80000` | 2 |
| `0x40490fdb` | 2 | `0x33bbbd2e` | `0x27780000` | 2 |
| `0x4096cbe4` | 3 | `0x324cde2e` | `0xa553c9cb` | 3 |
| `0xc096cbe4` | −3 | `0xb24cde2e` | `0x2553c9cb` | 3 |
| `0x4242c28f` | 31 | `0xbb9999a2` | `0xae000000` | 1 |
| `0x42500000` | 33 | `0x3e27a689` | `0xb14a0000` | 1 |

## Checked file spans

Three new spans total 52 data bytes. The pointer word `0x200c6634` uses the Main RAM2 load view and names the existing table, not a new table. The absolute-value veneer proves one new conservative RAM2 entry: the four instructions cover file `[0x00bb48,0x00bb56)`, or 14 candidate bytes. It does not expose a path beyond the `BX LR` return. The large-argument literals and code are unclaimed.

| Unpacked bytes | Witness |
| --- | --- |
| `0x19b270..0x19b288` | Three input cutoffs, near mask comparison value, first split pair |
| `0x19b290..0x19b2a8` | Second and third split pairs, inverse constant and existing table pointer |
| `0x19e21c..0x19e220` | Odd RAM2 address `0x002ba0c1` for binary32 absolute value |

```sh
python3 analysis/verify_xip_f32_medium_angle_reduction.py /path/to/unpacked.bin
```

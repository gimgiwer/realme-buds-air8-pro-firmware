# Sensor complex FFT: from section stages to ordered bins

English | [Русский](sensor-complex-fft-composition.ru.md) · [Radix entry](sensor-complex-fft-radix-entry.md) · [Binary32 butterfly](sensor-complex-fft-radix8-butterfly.md) · [Ordered swaps](sensor-fft-permutation.md) · [Real split and merge](sensor-real-fft-interior-pairs.md)

The local complex FFT in stock **1.1.0.90** composes a size-dependent prefix, two radix-8 passes per section and a separate output permutation. This joins the existing notes with a direct calculation over all three stored lengths. The 64-complex example also preserves intermediate binary32 rounding; the 128- and 256-complex comparisons use mathematical prefix operations, not a reconstruction of every rounded prefix instruction.

## What the radix-8 worker actually writes

For a 64-complex section, the worker takes each first-pass row from `j+8*p`, where both indices run from 0 to 7, and stores the eight outputs back at the same positions. In its rotated body, setup at `0x00540404..0x00540484` loads cosine and sine for branches 1 to 7 at respective pair indices `f*j*p` in the original-length table (factors 1, 2 or 4). The cosine cursor advances from branch 1 to 7, then rewinds **six** pair steps before loading the sine sequence. Branch 0 uses no coefficient pair.

Comparing the arithmetic at `0x00540490..0x005406b4` with the [zero-phase body](sensor-complex-fft-radix8-butterfly.md) gives the same staged pre-rotation values for the eight branches under the finite rounding model. For branches 1 to 7 the two sine products round separately, and the cosine products then join them in two FMAs. The following stores identify the position of each branch; real and imaginary values need not be written in that order.

| Branch | Real store | Imaginary store |
|---:|---|---|
| 0 | `0x005404e4` | `0x00540628` |
| 1 | `0x0054068a` | `0x0054068e` |
| 2 | `0x00540676` | `0x0054067a` |
| 3 | `0x005406a8` | `0x005406ac` |
| 4 | `0x00540670` | `0x00540630` |
| 5 | `0x0054069e` | `0x005406a2` |
| 6 | `0x00540680` | `0x00540684` |
| 7 | `0x00540694` | `0x0054069a` |

After all rows are complete, `0x005406f4..0x005406fe` changes the span to eight and scales the coefficient factor by eight. This leads back to the zero-phase path for eight contiguous groups, `8*g + p`, within each section. No final twiddle is needed in those eight groups.

## Composing the natural bin order

The [radix entry](sensor-complex-fft-radix-entry.md) supplies the sizes: for M=64 there is no prefix; for M=128 or 256 a radix-2 or radix-4 prefix respectively spans all sections. After the section passes, the caller at `0x00540ff2..0x00541038` applies the stored swaps to complete real/imaginary pairs. Since the reorder comes **after** the arithmetic in this direction, the final bin at index `k` reads the pre-swap position below; the real split at `0x00541044` follows, not precedes, that reorder.

```text
f = M // 64
if f > 1:
    for j in 0..63:
        across = DFT_f(X[j + 64*p] for p in 0..f-1)
        X[j + 64*p] = across[p] * W_M[j*p]   for every p
for base in 0, 64, ... M-64:
    for j in 0..7:
        across = DFT_8(X[base + j + 8*p] for p in 0..7)
        X[base + j + 8*p] = across[p] * W_M[f*j*p]   for every p
    for g in 0..7:
        X[base + 8*g : base + 8*g + 8] = DFT_8(that block)
after[k] = before[64*(k % f) + 8*((k // f) % 8) + k // (8*f)]
```

Here the formula is a mathematical composition, not the operation-by-operation precision contract. The checker replays the **actual** stored swap pairs and compares their positions with the formula; it does not replace the table with a self-inverse assumption. For each of M=64, 128 and 256, two dense synthetic complex inputs run through that composition with the stored phase coefficients between stages. The maximum absolute disagreement with a direct mathematical DFT is below one millionth in all six comparisons.

## One staged binary32 result

For M=64, feed complex position `n` the real value `(((13*n+3) % 23)-11)/16` and imaginary value `(((7*n+1) % 19)-9)/32`. Both are exact dyadic inputs. Record the first radix-8 phase, finish the eight second-pass blocks with the [staged binary32 butterfly](sensor-complex-fft-radix8-butterfly.md), then apply 28 stored swaps.

| Position | Real word | Imaginary word |
|---|---|---|
| After first pass, position 25 (row 1, branch 3) | `0xbc99a39a` | `0x3e42fd8f` |
| Before swaps 8 / after swaps bin 1 | `0x3eabec84` | `0xbe0f338c` |
| Before swaps 1 / after swaps bin 8 | `0xbfaa70d1` | `0xc0bfa9fb` |
| After swaps, bin 0 | `0x3ea00000` | `0xbe000000` |
| After swaps, bin 3 | `0xc0200272` | `0xbfd8516a` |
| After swaps, bin 63 | `0x3ec99fa5` | `0xbdefc67a` |

For bin 1, rounding the direct mathematical DFT to binary32 only once would give imaginary word `0xbe0f338a`, two units in the last place away from the staged result. The exact-word replay is therefore not interchangeable with rounding an ideal DFT at the end. These are arithmetic examples, not hardware results. This check also does not model signed zeros or exceptional floating-point inputs.

The [offline checker](../analysis/verify_sensor_complex_fft_composition.py) checks the pinned image and method/phase/store witnesses, then calculates both kinds of comparison. All code and data used here were previously mapped; no new spans or roots are claimed.

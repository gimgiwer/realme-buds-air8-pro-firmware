# LHDC v5: what crosses the boundary between two synthesis blocks?

English | [Русский](cp8-imdct-overlap.ru.md) · [Real transform](cp8-real-synthesis-dct.md) · [Window generation](cp8-window-coefficient-quantization.md) · [Overlap loop](cp8-overlap-reconstruction.md)

The ordinary local path in slot 8 carries a slice of the **previous transform**, not a copy of the previous output. On the synthetic two-block test below, dropping that slice changes only the beginning of block B. Its maximum disagreement with a direct inverse transform then exceeds four million internal integer units at each of the three sizes. This test ends at the synthesis output, before final PCM formatting.

See also: [LHDC v5: quantized output and raw overlap history](cp8-quantized-overlap-replay.md).

## From the real transform to the overlap

For P signed input words, R = P/2 complex pairs go through the two rotations and the normalized complex transform. The post-rotation accounts for R. Let U denote the resulting P-word approximation to the unnormalized type-IV cosine transform. The expansion at the [synthesis worker](cp8-synthesis-rotations.md) produces 2P words. For the inputs here, all negations fit.

```text
T = U[R:P] || −reverse(U[R:P]) || −reverse(U[0:R]) || −U[0:R]
Tref[j] = sum(x[i] * cos(π/P * (i+1/2) * (j+1/2+P/2)), i=0..P-1)
```

The second line is a separate, unnormalized inverse modified discrete cosine transform (IMDCT). For a real transform index q, reflection to 2P−1−q changes the cosine sign because 2π(i+½) is an odd multiple of π. Adding 2P also changes its sign. Applying those identities to q=j+P/2 gives exactly the four slices above in real arithmetic. The checker compares **all 2P words** against that direct sum before testing the overlap.

The caller at `0x002058d6` passes 1 to `0x002073a0`. Using the positive, even setup lengths here, L=(P−W)/2. At the start of the output the worker adds the signed products of old history with the reversed window and T starting at L with the forward window. It takes bits 31–62 of the **sum**, not of the products separately. It then copies T[L+W:L+P] unchanged and saves T[L+P:L+P+W] for the next block. The test uses separate output and history arrays. It does not model the [other branch](cp8-synthesis-overlap-alternative.md).

## Window and independent comparison

The test supplies K=50 and F=48000, 96000 or 192000 to the setup arithmetic. These are not observed rates. It reconstructs the mixed-precision sine calls and signed window integers from the image. In contrast, the direct reference uses a floating window `sin((π/2) * sin((π/2)*(i+1/2)/W)^2)` and keeps its **own** unquantized history. Forward and reversed ideal weights have squared sum one. For the reconstructed integers, the last column below is the maximum of `abs(w[i]^2 + w[W−1−i]^2 − 2^62) / 2^62`. None of the tested pairs has exactly zero residual.

| R | P | W | L | Maximum residual |
| ---: | ---: | ---: | ---: | ---: |
| 120 | 240 | 96 | 72 | 2.53876 × 10⁻⁷ |
| 240 | 480 | 192 | 144 | 2.20594 × 10⁻⁷ |
| 480 | 960 | 384 | 288 | 2.50753 × 10⁻⁷ |

## Two blocks and a control

Both histories start at zero by construction. A is zero except for `x[17]=2^22`; B uses `x[i]=(7919*i*i+23*i+17) mod 2000003 − 1000001`. Each entry is the maximum absolute difference over P output words, in the unnormalized internal scale. The control zeros the reconstructed history **only** before B, keeping the direct reference and all other calculations unchanged.

| P | A | B | B without history |
| ---: | ---: | ---: | ---: |
| 240 | 167.24 | 391.79 | 4179622.35 |
| 480 | 339.77 | 885.14 | 4192285.73 |
| 960 | 727.38 | 1966.69 | 4193464.30 |

For P=240, A starts with 438 but saves 479381 as its first history word. B starts with 480809. The P−W suffix stays identical in the control. These figures check order, signs, scaling and the handoff for these specific inputs, not an error bound, audio quality measurement or evidence of lossless playback.

**Reproduce:** `python3 -B analysis/verify_cp8_imdct_overlap.py unpacked.bin`. The [checker](../analysis/verify_cp8_imdct_overlap.py) checks the source image, reuses the instruction witnesses and pins a digest of every little-endian signed output word followed by every saved word for each block. No firmware is run and no new byte ranges or code roots are claimed.

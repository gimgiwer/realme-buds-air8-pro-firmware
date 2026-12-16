# Spatial PCM: replaying two local delay blocks

English | [Русский](xip-spatial-delay-block-replay.ru.md) · [Delay rings](xip-spatial-delay-rings.md) · [Prefilter](xip-spatial-delay-prefilter.md) · [Pair mix](xip-spatial-delay-pair-mix.md)

This combines the already checked parts of the local worker at `0x0c0e03e0` in stock **1.1.0.90**. It covers the normal finite path for one set of scratch buffers, from the two input arrays and prior working mix to the updated mix and retained state. It is not a replay of the preceding FIR, the whole playback chain, or an acoustic test.

See also: [Spatial PCM: scratch capacity and lane order](xip-spatial-delay-scratch-lifetime.md).

## Appends and prefixes are different inputs

The caller at `0x0c0df8a6` passes the first-set input and work pointers. Within `0x0c0e040c..0x0c0e0442` the three scratch buffers receive A, A and B after their respective retained prefixes of **115, 215 and 215 words**. The prefilter loop at `0x0c0e0480` replaces only the third buffer's appended B; the loop at `0x0c0e04c6` subtracts that filtered append from the working mix D with one fused operation and the local scale.

The first ring at `0x0c0e04f8` reads the **head** of the first buffer plus the filtered **append** of the third. The two pairs starting at `0x0c0e05ec` and `0x0c0e0664` instead read the second and third **heads**, respectively, in that order. The worker gives the output of the first pair to the second pair. It does not read the sixth ring descriptor in the bounded body. The three copy calls at `0x0c0e058a`, `0x0c0e0594` and `0x0c0e059e` then move each suffix from index N back to its prefix, rather than copying all three appends to zero.

```
P1 = retained[0] + A
P2 = retained[1] + A
P3 = retained[2] + B
P3[215:215+N], history = prefilter(B, history)
D = subtract_prefilter_fused(D, P3[215:215+N])
for i in 0 .. N-1: D[i] = ring0(P1[i], P3[215+i], D[i])
for i in 0 .. N-1:
    D[i] = pair12(P2[i], D[i])
    D[i] = pair34(P3[i], D[i])
for P, K in [(P1,115), (P2,215), (P3,215)]:
    retain P[N:N+K]
```

For N=128, first-ring samples 0 through 114 read the first retained prefix; samples 115 through 127 read current A[0:13). Both pairs read entirely within their respective 215-word prefixes. In the next block the first prefix is the previous A[13:128). In each longer prefix the first 87 words are older retained data; the next 128 are the previous append, including filtered B for the third buffer.

## Two synthetic blocks

The fixture uses the same fixed stock operand words, with invented finite arrays. Start rings and the four IIR history words at zero, ring cursors at index zero, and explicitly seed scratch prefix j at i with `((3*i+5*j)%13-6)/128` for j=0, 1, 2. For block b=0 or 1 use `A[i]=((7*i+3+5*b)%23-11)/64`, `B[i]=((11*i+5+3*b)%19-9)/64` and `D[i]=((5*i+2+7*b)%17-8)/128`. This initial state is a test fixture, not a startup observation.

| Value | Block 0 | Block 1 |
| --- | --- | --- |
| Mix at index 0 | `0xbcb1f5d3` | `0x3d88a816` |
| Mix at index 2 | `0x3c91c4a7` | `0xbd7ef852` |
| Mix at index 87 | `0x3d6ba0c9` | `0xbcdab707` |
| Mix at index 127 | `0xbd28cd43` | `0x3e0bcee6` |
| Next cursors for rings 0–5, in words | 272, 225, 87, 272, 2, 0 | 144, 97, 174, 144, 4, 0 |

Block 1 crosses the first repeat of cell zero in rings 4 and 2 at indices 2 and 87, respectively. Their new cell-zero words are `0xbcc3d70a` and `0x3d533332`. Replacing the pair heads with appends only in block 1 changes its first mix word to `0x3da7a55f`. Resetting just the saved prefixes before block 1 instead changes it to `0x3cc1796d`. Both are comparisons against different host calculations, not alternative firmware modes.

## Verification

The [verifier](../analysis/verify_xip_spatial_delay_block_replay.py) rechecks the leaf instruction and operand evidence. It checks exact binary32 mix and IIR words, cursor indices, and SHA-256 snapshots of all output, retained prefix and ring words in little-endian order for each of the two blocks. No new byte annotations or code roots are added; no firmware ran.

```sh
python3 analysis/verify_xip_spatial_delay_block_replay.py unpacked.bin
```

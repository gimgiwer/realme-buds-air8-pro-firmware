# CP0 real FFT setup and packed-bin adapters

English | [Русский](cp0-audio-transform.ru.md) · [Vocplus windowing](xip-local-audio-math.md) · [CP0 code](cp0-code.md) · [Firmware map](firmware-map.md)

Static evidence for stock firmware **1.1.0.90**. Code addresses use the slot-0 execution view based at `0x00200b80` unless marked Main XIP or RAM1; file offsets are explicit. This is the real FFT used by an ordinary voice STFT path, not the separate upper-RAM transform. The firmware was not run.

See also: [Voice inverse transform and overlap](xip-stft-synthesis-lanes.md).

See also: [CP0 real FFT: mirrored bins and endpoints](cp0-real-fft-mirror-fold.md).

## Entry and size dispatch

The Vocplus STFT constructor calls the Main XIP FFT factory at `0x0c1084fc` → `0x0c1083e0`. The factory allows format `0x0403` or `0x0804` and calls `0x0c108408` → `0x0c1b62a0`. The veneer loads odd pointer `0x00204119` at `0x0c1b62a2` and branches through it at `0x0c1b62a8`. The factory installs the forward, inverse and reset callbacks at `0x0c10840c..0x0c10841a` and stores the non-null CP0 state at offset 0. The Main XIP adapters `0x0c108434`, `0x0c108448` and `0x0c10845c` pass the state and branch through the respective slots at offsets 4, 8 and 12.

| Requested points | Internal N | Quarter size M | Coefficient storage | Per-instance scratch |
|---:|---:|---:|---:|---:|
| 240 | 256 | 64 | 512 B | 1,024 B |
| 256 | 256 | 64 | 512 B | 1,024 B |
| 480 | 512 | 128 | 1,024 B | 2,048 B |
| 512 | 512 | 128 | 1,024 B | 2,048 B |

Requested 240 and 480 are therefore **not** native transform lengths here. The dispatch at `0x0020412a..0x0020415e`, `0x0020418e..0x002041a4` and `0x002041f0..0x00204216` puts effective **N** in the first word of the CP state. The adapter copies and processes N floats; it does not supply a 16- or 32-sample zero tail. The separate [windowing caller](xip-local-audio-math.md) zero-fills any positive remainder before invoking it.

## Shared table setup and reset

The four-word cache at `0x20101944` holds the use count, effective N, metadata pointer and coefficient pointer, in that order. On a matching hit the constructor increments the nonzero count and copies the two pointers to CP state offsets 4 and 8. When the count is zero it allocates **64 bytes** of metadata and **2N bytes** of coefficients, checks the allocator status word at context offset 24 and installs the new entry. It calls both table builders only when both table pointers are non-null. A nonzero count with a different effective N logs a reuse mismatch and returns null without rebuilding or clearing the cache. An unsupported request also logs and returns null. A separate **4N-byte** scratch request is stored at CP state offset 12 without a second null test in this routine.

The calls at `0x002041de` and `0x002041ea` initialize two M-float coefficient rows; the second starts **N bytes** after the first. Each uses binary32 **step = (stored π/4) / (M/2)**. For the first row the builder writes `(1, 0)`, equal cosine values at the central pair, and for even indices below the middle, writes `(cos, sin)` at the front and `(sin, cos)` at the mirror. It then tail-calls the pair permutation at `0x0020313c` on that row. The second writes `cos` at index 0, half that value at the middle, and for each interior index below the middle writes `0.5 × cos` there and `0.5 × sin` at the mirror index, with angle `index × step` rounded before the trig calls. These rows are generated in memory, not coefficient blobs in the image.

The reset at `0x0020438c` tail-branches at `0x00204392` to `0x002b3010` → `0x002b028c`, the [known RAM1 fill shim](ram1-utilities.md). This writes 16 zero bytes at the cache address. It does not decrement just one use, free the pointers, clear the per-instance scratch, or reset the separate window cache at `0x20101954`.

## Packed real and imaginary values

The forward callback at `0x00204230` copies N raw 32-bit sample words to scratch, calls the common core at `0x00203c2c` with direction **+1**, and emits **N/2 + 1 pairs**. Packed slots 0 and 1 supply the real DC and Nyquist values; their output imaginary fields are literal +0. The interior real values are copied unchanged, and the imaginary values are negated. The inverse callback at `0x002042cc` reconstructs the same packing, ignoring the DC and Nyquist imaginary fields, calls the core with direction **−1**, and writes **N real values**, each multiplied by binary32 **2/N** after the core returns. Both copy the input halfword at descriptor offset `0x0a` verbatim to the output descriptor; its physical meaning is not assigned here.

```c
// S: N floats of scratch. B: N/2+1 complex bins. K = N/2.
copy_words(S, input, N);
real_core(N, +1, S, metadata, tables);
B[0] = pair(S[0], +0.0f);
for (int k = 1; k < K; ++k)
    B[k] = pair(S[2*k], -S[2*k+1]);
B[K] = pair(S[1], +0.0f);

S[0] = B[0].re;
S[1] = B[K].re;
for (int k = 1; k < K; ++k) {
    S[2*k] = B[k].re;
    S[2*k+1] = -B[k].im;
}
real_core(N, -1, S, metadata, tables);
float scale = 2.0f / (float)N;
for (int i = 0; i < N; ++i)
    output[i] = S[i] * scale;
```

The core tests the direction at `0x00203c3a..0x00203c52`. The forward path calls the pair permutation first at `0x00203c58`; the inverse path starts with reconstruction arithmetic and reaches the permutation at `0x00203e74`. The alternate call at `0x002040f4` belongs to a generic short-size branch, not either admitted size. For the two admitted effective sizes, the common complex stages at `0x002033bc` and `0x002036b0` are reached through the size-dependent branches at `0x00203ee4` and `0x002040b8`. This does not establish a third effective size, external library version, bit-exact round trip, or live audio behavior.

The checker feeds a synthetic packed stage with `DC=9`, `Nyquist=-2` and interior slot pair `(3, -4)` to the adapter model; it gets bins `(9,+0)`, `(3,4)` and `(-2,+0)`. With N=256, a synthetic inverse-core result of `(32, -16, 0, 128)` yields `(0.25, -0.125, 0, 1)` after scaling. These are host arithmetic examples for the adapter, not an FFT run or measured production values.

## Literal spans and control flow

All spans are half-open **unpacked file offsets**, distinct from runtime addresses.

| Span | Evidence |
|---|---|
| `[0x020cc8,0x020ccc)` | Binary32 π/4 word `0x3f490fdb` loaded by the first builder at `0x00203b18`. |
| `[0x020d50,0x020d54)` | Same binary32 word; second builder load at `0x00203bb8`. |
| `[0x02134c,0x021358)` | Constructor loads at `0x0020413e`, `0x00204162` or `0x0020418e`, and `0x0020421a`: unsupported-size diagnostic, cache address, reuse-mismatch diagnostic. |
| `[0x0214c0,0x0214c4)` | Reset's cache pointer loaded at `0x0020438c`. |
| `[0x19e2ac,0x19e2b0)` | Main XIP veneer word `0x00204119` for the CP0 constructor. |

The four grounded CP0 entries are `0x00204118`, `0x00204230`, `0x002042cc` and `0x0020438c`. The constructor's two returns are at `0x0020414a` and `0x0020418a`; its diagnostic helper has a return path. The adapters return at `0x002042c6` and `0x0020435e`. The reset tail-branches outside slot 0. These edges, plus the first builder's tail branch at `0x00203b9c` and the second's return at `0x00203c26`, keep the walk out of the literal words without treating diagnostics as non-returning.

```sh
python3 analysis/verify_cp0_audio_transform.py unpacked.bin
```

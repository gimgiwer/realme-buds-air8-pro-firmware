# CP0 real FFT: stock coefficient generation for 256 and 512 samples

English | [Русский](cp0-fft-stock-coefficient-generation.ru.md) · [Real FFT wiring](cp0-audio-transform.md) · [Pair permutation](cp0-fft-pair-permutation.md) · [Forward and inverse replay](cp0-real-fft-forward-inverse.md) · [Sine and cosine kernels](xip-f32-eq-trig-kernels.md) · [Float32 range reduction](xip-f32-medium-angle-reduction.md)

The local CP0 real-FFT setup calls two XIP trigonometric wrappers to fill its coefficient rows. The earlier full replay used ideal mathematical sine and cosine rounded on the host. This companion keeps the same FFT fixture and replaces only the coefficient arithmetic with a host transcription of the compiled binary32 paths. The two midpoint calls take a different path from every other trigonometric call made by these builders.

See also: [CP0 voice: two-hop spectral loopback](cp0-voice-stft-two-hop-replay.md).

## Two related rows

The setup selects `M = 64` or `M = 128` at `0x002041f4` or `0x00204208` for `N = 256` or `N = 512` real samples. Both builder calls, at `0x002041de` and `0x002041ea`, receive `M`. They independently convert `h = M/2` to binary32, divide the stored angle word `0x3f490fdb` by it, then round each `j × delta` at its multiply. The constants are read from file offsets `0x020cc8` and `0x020d50` at `0x00203b18` and `0x00203bb8`. The steps are `0x3cc90fdb` and `0x3c490fdb`, respectively. Here `RN` denotes binary32 rounding to nearest, ties to even.

The first row `W` serves the complex butterflies. Its interior loop at `0x00203b50..0x00203b8a` advances `j` by two and writes a mirrored pair. The midpoint cosine call at `0x00203b36` supplies both words of the middle pair. The tail branch at `0x00203b9c` permutes **whole pairs** afterward. The second row `C` serves the [real mirror fold](cp0-real-fft-mirror-fold.md). Its midpoint cosine call at `0x00203bd0` supplies two values; the loop at `0x00203bf0..0x00203c20` advances by one, halves each result separately and writes one ascending and one descending row position. It does not bit-reverse `C`.

```c
float delta = RN(pi4 / h);
W[0] = 1.0f; W[1] = +0.0f;
W[h] = W[h + 1] = cos_fw(RN(h * delta));
for (j = 2; j < h; j += 2) {
    float a = RN(j * delta), c = cos_fw(a), s = sin_fw(a);
    W[j] = c; W[j + 1] = s;
    W[M - j] = s; W[M - j + 1] = c;
}
permute_whole_pairs(W);
C[0] = cos_fw(RN(h * delta));
C[h] = RN(C[0] * 0.5f);
for (j = 1; j < h; ++j) {
    float a = RN(j * delta);
    C[j] = RN(cos_fw(a) * 0.5f);
    C[M - j] = RN(sin_fw(a) * 0.5f);
}
```

## Why the midpoint reduces the angle

The CP0 sine call at `0x002081f0` branches through `0x0020e1a0` and the cosine call at `0x002081f4` through `0x0020e160`. Their odd target words, at file offsets `0x02b2d4` and `0x02b294`, select XIP `0x0c1b2fb1` and `0x0c1b2f29` respectively. The wrappers compare raw **absolute-value** words to the inclusive limit `0x3f490fd8` before taking the direct kernel with zero tail.

For the only reduced angle here, both midpoint cosine calls pass `0x3f490fdb`, three word steps above that limit. The wrapper calls the reducer at `0x0c1b2f48`. Its one split returns quadrant 1 and residual words `0xbf490fda` and `0xb2888600`. That quadrant calls the compensated sine kernel at `0x0c1b2f7e` and negates its result. The midpoint cosine word is `0x3f3504f3`; its half is `0x3eb504f3`. Forcing a direct cosine gives the same rounded midpoint on the host, but does not reproduce the branch. Neither row requests midpoint sine.

The two builders together make 92 direct calls and two reduced calls for `N = 256`, and 188 direct calls and two reduced calls for `N = 512`. For an interior angle `0x3ec90fdb` (index 16 or 32), the direct cosine kernel yields `0x3f6c835f` versus ideally rounded cosine `0x3f6c835e`. This difference remains after the pair permutation and after scaling in the second row.

## Host replay

These comparisons use the [same deterministic samples and row order](cp0-real-fft-forward-inverse.md) as the prior ideal-trigonometry replay. “Different words” counts unequal binary32 words in permuted `W`, unpermuted `C`, interleaved forward bins and inverse time samples, respectively. Neither host replay executes the firmware or measures the device. Exact zero in the arithmetic model does not track the sign of intermediate zeros.

| Samples | Different W / C / forward / inverse words | Largest absolute reconstruction difference |
|---:|---|---|
| 256 | 8 / 8 / 185 / 182 | 11 / 2^25 |
| 512 | 16 / 15 / 431 / 429 | 7 / 2^24 |

The checker compares complete SHA-256 signatures for both rows and both outputs, independently counts wrapper branches, and checks the exact reconstruction differences. These are counts for this synthetic fixture, not device error bounds. All instructions and literal ranges used here were previously mapped.

### Reproduce

```sh
python3 -B analysis/verify_cp0_fft_stock_coefficient_generation.py unpacked.bin
```

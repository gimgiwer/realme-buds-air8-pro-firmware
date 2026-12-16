# Vocplus voice STFT: two-hop host replay with the compiled window arithmetic

English | [Русский](cp0-voice-stft-two-hop-replay.ru.md) · [Local window setup](xip-local-audio-math.md) · [Per-lane synthesis](xip-stft-synthesis-lanes.md) · [CP0 FFT coefficient generation](cp0-fft-stock-coefficient-generation.md)

Stock 1.1.0.90 separates the raw analysis history from the weighted synthesis history. This check joins the existing local XIP paths and the CP0 forward and inverse arithmetic for the nominal `H = 240`, `L = 480`, `N = 512` case. The host sends each forward spectrum unchanged to the inverse solely to isolate this chain. This is not a stock processing graph, firmware execution or a device measurement.

## The window uses multiply, then divide

The window builder writes raw zero at `0x0c108844`. The nominal even-length loop at `0x0c108922..0x0c10894a` calculates indices 1 through 240 inclusive. The reverse copy at `0x0c1088ae..0x0c1088b8` copies those 240 words, ending with a midpoint self-copy. The resulting row has 480 words, not 512.

The constant at file offset `0x0f0960` is the binary32 word `0x40c90fdb`. At `0x0c10892c` and `0x0c108930`, the code rounds the product with the index **before** dividing by 480 and rounding again. This differs from pre-dividing the angular step as in the FFT coefficients. At `0x0c108934` the cosine call passes through `0x0c1b5e30` to odd target `0x002081f5`, selecting the same cosine wrapper used by the FFT builders. The two following arithmetic instructions subtract the result from 1, then multiply by 0.5. At `0x0c108940` the square-root call passes through `0x0c1b6630` to odd target `0x002081d9`; on the nominal nonnegative inputs it executes `VSQRT` at `0x002081e6`.

```c
float theta = RN(RN(k * stock_two_pi) / L);
float w = sqrt_RN(RN(0.5f * RN(1.0f - cos_fw(theta))));
```

Here `RN` denotes binary32 rounding to nearest, ties to even. For this window the host counts 59 direct cosine calls, 120 reductions to quadrant 1 and 61 to quadrant 2. Two of those reductions use a second split. The window starts at `0x00000000`, reaches `0x3f800000` at 240 and has equal first/last nonzero neighbors `0x3bd67055`. Pre-dividing the angular step changes 47 of 240 angle words and 52 of 480 final window words.

## Two separate histories

On analysis, the raw lane buffer keeps one hop. The helper `0x0c108534` copies the new hop into its second half, applies the window into separate transform scratch, then shifts the **raw** new half into the retained half at `0x0c108582`. It clears the final `N - L = 32` scratch words at `0x0c1085a6` before calling the forward transform. The total is 512 input words and 257 packed spectrum pairs in real/imaginary output order.

On synthesis, the helper `0x0c1085ac` invokes the inverse and shifts the retained second half of a **different** lane buffer into its first half at `0x0c1085f8`. The first result at `0x0c1089fc` fuses multiplication and addition into the previous retained value. The second at `0x0c108a02` is only a multiplication and replaces the retained sample. The output copy at `0x0c108614` returns 240 words. Inverse scratch indices 480 through 511 are not another hop or a source for either half.

```c
// Each call: A is raw analysis history, S is weighted synthesis history.
time[0:L] = RN(window[0:L] * concat(A, incoming));
time[L:N] = +0.0f;
A = copy(incoming);
bins = forward(time);
x = inverse(bins);  // deliberate unchanged spectrum in this host fixture only
for (j = 0; j < H; ++j) {
    output[j] = fma(window[j], x[j], S[j]);
    S[j] = RN(window[H + j] * x[H + j]);
}
```

## What the two-call fixture checks

Starting with zero histories, the two incoming hops use `RN(((37*k + 11) % 113 - 56)/57)` and `RN(((53*k + 19) % 127 - 63)/67)` for `0 <= k < 240`. The checker hashes all window and time-scratch words, spectrum pairs, inverse samples, 240-word outputs and retained halves. This host model canonicalizes exact signed zeros.

| Host control | Result |
|---|---:|
| First output compared with zero | Peak absolute difference 5141457 / 2^45 |
| Second output compared with the first raw incoming hop | Peak absolute difference 1 / 2^22 |
| Discard raw analysis history before the second call | 239 / 240 second-output words change |
| Discard weighted synthesis history before the second call | 240 / 240 second-output words change |
| Separate multiply and add instead of the synthesis FMA | 39 / 240 second-output words change |

The last two controls leave the second retained half unchanged. These values test the arithmetic and separate state dependencies only. They do not measure an overlap latency, active device setting or output quality.

## Checked file spans

| Unpacked span | Direct evidence |
|---|---|
| `[0x19de3c,0x19de40)` | Four-byte odd target `0x002081f5` at the cosine veneer's load `0x0c1b5e32`. |

The square-root word at `[0x19e63c,0x19e640)` and the setup's window literal pool were already typed. This adds no instruction-walk root.

### Reproduce

```sh
python3 -B analysis/verify_cp0_voice_stft_two_hop_replay.py unpacked.bin
```

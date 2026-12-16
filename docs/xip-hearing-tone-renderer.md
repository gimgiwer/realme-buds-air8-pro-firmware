# Main XIP hearing-test tone rendering

English | [Русский](xip-hearing-tone-renderer.ru.md) · [Test tones and ear scan](hearing-and-ear-scan.md) · [Hearing compensation EQ](hearing-compensation-playback-eq.md)

Static evidence for stock firmware **1.1.0.90**. This report describes the local HD test-tone generator. Numbers below describe a PCM calculation, not calibrated sound pressure, a hearing assessment, or measured playback.

## Stream callback and stored state

The stream setup loads odd callback pointer `0x0c0930b1` at `0x0c0931fc` and writes it into the descriptor at `0x0c093200`. The callback at `0x0c0930b0` passes the destination and **floor(input byte count / 4)** to the renderer `0x0c093630` and returns the original byte count, not the renderer's return value. The renderer has a normal rejected branch at `0x0c093760` which returns −1 before generating samples. In the admitted branch it writes one 32-bit word per sample. A returned byte count alone does not establish that the samples were generated.

The reset at `0x0c093604` writes envelope divisor **1152** to `0x200c8ccc`, envelope **0** to `0x200d6c4a`, sample phase **0** to `0x200d6c68` and accepted-call counter **0** to `0x200d6c6c`. The cosine table and frequency steps are [already documented](hearing-and-ear-scan.md#hd-how-the-tone-is-generated); a sample reads the **current** phase, then advances it.

## Envelope within a call and over the counter wrap

The ordinary accepted path reads the **old** call counter C. At `0x0c09364a..0x0c09365c` and `0x0c093712..0x0c09375e` it chooses target M (the divisor) for C=0..31, otherwise zero for C=32..63, then stores the next counter. In particular old C=63 stores zero **but still renders with target zero**. Only the following accepted call uses the rise target again. An accepted call with zero output samples still advances the counter but advances neither phase nor envelope. These are counts of admitted callbacks, not elapsed time.

Before **each sample**, the signed halfword envelope E moves up or down by one toward the current call's target; at equality it is unchanged. For M≠0 the renderer uses binary32 **E/M** as the envelope factor. Its separate zero-divisor diagnostic at `0x0c093704..0x0c093710` substitutes a factor of **1.0**, not zeros or a division. The default reset uses M=1152; the fallback describes code behavior, not an instruction to edit playback state.

## Gain and signed output

The gain setter reads the stored signed dB word, converts it to binary32, adds the stored frequency-specific calibration float and divides by 20. The call `0x0c09356a` via `0x0c1b5ed0` reaches `0x002ba0ec` with base 10. The result is retained at `0x200c8cd0`. Multiplying that result by 10,000 and truncating at `0x0c09356e..0x0c09357e` forms a **diagnostic integer only**; the unscaled pow result is saved. The calibration offsets describe software gain, not audible loudness.

For nominal finite arithmetic, the renderer at `0x0c093678..0x0c0936e4` implements the following. `f32` denotes a separately rounded binary32 operation. Conversion `trunc` acts toward zero for the shown representable results.

```c
int target = old_call_count < 32 ? M : 0;
call_count = old_call_count == 63 ? 0 : old_call_count + 1;
for (int i = 0; i < samples; i++) {
    E += E < target ? 1 : (E > target ? -1 : 0);
    float g = f32((M == 0 ? 1.0f : f32((float)E / (float)M)) * G);
    float s = f32((float)cosine[phase] * g);
    output[i] = trunc(s * 256.0f);
    phase = (phase + step) % 96;
}
```

The converter at `0x0c0936b8` is `VCVT.S32.F32 #8`, not an unscaled float-to-integer conversion or a rounded halfword store. It converts the already rounded product to a signed integer with eight fractional bits and the result is written as a full word at `0x0c0936c0`. There is no separate clip or nearest-integer rounding step in this loop. In the phase update, the multiplier word `0x2aaaaaab` and shifts compute the integer quotient used to subtract a multiple of 96.

For an artificial gain G=0.25, default M, step 16, old C=31, phase 0 and E=1151, one sample moves E to 1152, writes **1,482,688**, and leaves phase 16 and counter 32. The next one-sample call uses target zero, moves E down to 1151 and writes **740,668** from cosine index 16. An independent example with old C=63, phase 95 and E=1 writes zero after stepping E down, then leaves phase 15 and counter 0. Counter wrap alone does not reset phase.

## New byte evidence

The half-open file ranges below add **104 data bytes** and support the anchored callback. They do not reclassify the cosine table, calibration array or shared power veneer.

| Unpacked range | Confirmed use |
|---|---|
| `[0x07b2b4,0x07b2b8)` | Odd pointer to the stream callback. |
| `[0x07b5e4,0x07b604)` | Gain state addresses, 10,000 diagnostic scale and diagnostic pointers. |
| `[0x07b620,0x07b630)` | Four reset-state pointers. |
| `[0x07b768,0x07b79c)` | Renderer state pointers, cosine table pointer, integer reciprocal multiplier and diagnostic pointers. |

```sh
python3 analysis/verify_xip_hearing_tone_renderer.py unpacked.bin
```

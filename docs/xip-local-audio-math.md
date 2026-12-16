# Main XIP: Vocplus voice windows and overlap-add

English | [Русский](xip-local-audio-math.ru.md) · [Call audio](call-audio.md) · [Voice DSP presets](ram1-voice-dsp.md) · [Firmware map](firmware-map.md)

Static evidence for stock firmware **1.1.0.90** in unpacked file range `0x0f0300..0x0f2de4`. File spans are half-open. Main XIP instruction addresses are file offsets plus `0x0c018000`. No firmware or device was run.

See also: [Voice STFT input lanes](xip-voice-stft-analysis-module.md).

## An ordinary voice STFT, separate from the other FFT path

The Vocplus core calls its STFT constructor at `0x0c107d14` → `0x0c1084c0`. The CP-side setup also reaches it via the call at `0x00207a8a` and veneer `0x0020e100`. The constructor passes the transform length **N** to the real FFT factory through `0x0c1084fc` and passes **2 × hop** to the window constructor at `0x0c10850c`. Both the CP real FFT factory at `0x00204118` and the window constructor at `0x0c1087e8` accept **240, 256, 480 or 512** points. Those generic limits are not the sizes selected for every call.

The ordinary core selector at `0x0c107cb6..0x0c107ce2` uses **N=256** for hops of **120 or 128** samples and **N=512** for **240 or 256**. The previously traced 16 kHz, 15 ms call setup gives a hop of **240 samples**, hence an FFT of **512 points** and **32 zero-filled scratch samples** on the analysis path. A 120-sample hop analogously gives **256 points** and **16 zeros**. The accepted format code for this window constructor is `0x0403`; its coefficients and processing buffers here use float32. This is separate from the [upper-SRAM CMSIS FFT](upper-ram-audio.md) and its [precomputed half-windows](ram2-tail.md).

## Window generation and use

The window builder sets sample 0 to zero, calculates up to the midpoint, then mirrors the other half. At `0x0c108922..0x0c10894a` it computes **w[k] = sqrt(0.5 × (1 − cos(2πk/L)))**, with float32 operations; at `0x0c1088a4..0x0c1088b8` it copies **w[L−k] = w[k]**. Here **L = 2 × hop** is the window length; the FFT length **N** can be larger. This is a **periodic square-root Hann**, with denominator **L**, not **L−1**. The cache uses a pointer/count pair at `0x20101954`: this helper reuses the pointer when the count is nonzero and increments the count. The cleanup path at `0x0c108984` clears the pair and an adjacent eight-byte slot. No lifetime or cross-configuration caching behavior beyond these local operations is assumed.

| Path | What the code does |
|---|---|
| Time → frequency | `0x0c108534` appends one hop to saved samples, multiplies the two-hop window, rolls the retained input, zeros any positive FFT-length remainder, then calls the forward FFT. |
| Frequency → time | `0x0c1085ac` checks complex and float formats, calls the inverse FFT, and shifts the working buffer by the hop. The window callback at `0x0c1089d0` adds the weighted first half to the existing first half and **replaces** the second half with its weighted values. The caller copies one hop to the output. |

The FFT wrapper installs the odd CP pointers for forward, inverse and cleanup at `0x0c10840c..0x0c108414`. The forward CP adapter expands its packed result to real/imaginary pairs: it gives DC and the last bin zero imaginary components and flips the sign of each interior imaginary component when unpacking at `0x00204298..0x002042ae`. This is a representation change, not a second transform. The static code does not establish measured latency, spectral response, or bit-exact reconstruction.

## Reproduce

The checker verifies eight ordinary entry witnesses and **eight disjoint literal spans (64 bytes)**, all inside the assigned range. It checks the stock image hash, CP/XIP call links and numeric operations; it does not extract models or classify unrelated bytes.

```sh
python3 analysis/verify_xip_local_audio_math.py unpacked.bin
```

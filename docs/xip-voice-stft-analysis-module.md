# Main XIP: voice STFT analysis module, per-lane history and shared FFT

[Русский](xip-voice-stft-analysis-module.ru.md) · [Local STFT math](xip-local-audio-math.md) · [Voice module registry](voice-module-registry.md) · [Voice routes and buffers](xip-voice-route-buffers.md)

The compiled `t2f` module converts one time-domain hop per input lane to a separate frequency-domain result. Each lane retains an independent unwindowed history. The windowed work buffer and forward FFT are reused across lanes, serially. This describes the registered ordinary binary32 path of firmware 1.1.0.90, not physical channel identities or measured use.

## Registry and working objects

The setup record for ID `0x010000` at file `0x206e78` points to table `0x2c21f10c`. Its first two stored words are `0x0c10866d` (constructor) and `0x0c108635` (process). The graph setup calls its ordinary instance builder at `0x0c107e58`; the builder loads the record at `0x0c107a80` and calls the constructor through the table at `0x0c107a96`. The latter reads its `t2f` label at `0x0c108674` and installs the same table at `0x0c1086ba`. This pass does not classify the table words beyond the two methods.

The constructor compares the two port counts at `0x0c10868a..0x0c108692`. With K matching lanes it creates K auxiliary buffers at `0x0c1086c6..0x0c1086d6`, passing N (transform length), H (hop length) and the format to `0x0c108468`. That helper allocates N × (format >> 8) raw bytes and stores the format, H and N separately. Thus each matched binary32 lane has its own 4N-byte raw work area. In the module object +0x04 holds the array of those private descriptors, +0x08 holds one shared STFT core from the graph context, and +0x0c holds K. The distinct historical H samples are kept in each raw area, not in the shared transform scratch.

The checked stored route record has **five time-domain ports followed by five frequency-domain ports**, as documented in the linked route report. This is a stored layout, not a count of physical or currently active microphones. In the nominal core constructor the existing hop selection maps H=120 to N=256 and H=240 to N=512.

## One forward transform per pair

The process method `0x0c108634` pairs input descriptor i with output descriptor K+i and passes their +0x08 subrecords at `0x0c10865e..0x0c108662`. For each pair it invokes `0x0c108534` with that lane's private history and the same shared STFT core. The binary32 branch appends the H new samples after H saved samples at `0x0c10854a..0x0c108568`, applies the periodic square-root Hann to these 2H values into shared work at `0x0c108574`, then copies the new **unwindowed** H samples back into the lane history at `0x0c108582`. The padding starts at shared scratch +8H bytes; `0x0c10859a..0x0c1085a6` clears N−2H floats when that difference is positive. Only after these steps does `0x0c108596` hand the work buffer and this lane's output to the FFT wrapper. The first call completes before the next lane advances.

```c
for (int i = 0; i < K; ++i) {
    memcpy(raw[i] + H, samples_in[i], H * sizeof(float));
    for (int j = 0; j < 2*H; ++j)
        work[j] = raw[i][j] * window[j];
    memmove(raw[i], raw[i] + H, H * sizeof(float));
    for (int j = 2*H; j < N; ++j)
        work[j] = 0.0f;
    real_fft_forward(shared_fft, work, bins_out[i]);
}
```

The FFT wrapper `0x0c108434` uses its stored forward callback `0x00204230`, as previously shown in [the CP0 real FFT analysis](cp0-audio-transform.md#packed-real-and-imaginary-values). It writes N/2+1 complex bins per lane to that lane's output, 129 bins for N=256 or 257 for N=512. The stored route has an output for each input: this callback does not sum or combine spectra.

Synthetic staging example: with H=120 and N=256, lane A has only saved sample 60 equal to 2; lane B has all-zero saved samples. Their current first samples are 3 and 7 respectively, other current samples zero. Before the corresponding FFT calls the two scratch images have sample 60 approximately 1.414 and 0, and sample 120 equal to 3 and 7, respectively. All 16 padding samples are zero on both calls. The next retained first samples are 3 and 7. These check the layout and history transfer without running an FFT or device.

## Checked file spans

| Half-open unpacked range | Evidence |
| --- | --- |
| `[0x1a99b9,0x1a99bd)` | NUL-terminated `t2f` constructor name. |
| `[0x20710c,0x207114)` | Exactly the two leading method words. |

These add 12 bytes; the registered record, constructor literals and transform table literals were previously mapped. Run `python3 -B analysis/verify_xip_voice_stft_analysis_module.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_voice_stft_analysis_module.py) checks the pinned instructions and data, plus a synthetic staging example, without executing firmware.

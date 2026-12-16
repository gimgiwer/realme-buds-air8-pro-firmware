# Main MCU: call playback PCM output

English | [Русский](main-call-pcm-output.ru.md) · [Call audio](call-audio.md) · [Playback EQ](xip-audio-state-islands.md#adjacent-ordinary-playback-eq)

In **1.1.0.90**, the call playback callback can duplicate a mono PCM half-buffer into two interleaved lanes **without changing the sample values**. It does this only when no output hook is installed and the channel byte is exactly 2. The checked playback setup writes **1**, so the presence of the duplication code is not evidence that the checked setup uses two-channel output.

See also: [Local call PCM gain processing](main-call-gain-processing.md).

## Half-buffer address and final lane writes

Setup at `0x0c1a9520..0x0c1a954a` installs Thumb callback `0x0c1a7ed9` for stream 0, direction 0, with 24-bit values in 32-bit words. Setup stores the output-buffer base at `0x2013bf10`, full byte size at `0x2013bf18` and channel byte at `0x2013beec`. The latter gets the same constant 1 as the stream configuration at `0x0c1a94d6..0x0c1a94da`.

At `0x0c1a7ef8..0x0c1a7f2c`, the callback selects the first half if its incoming buffer pointer equals the stored base; otherwise it selects the second half at base plus half the stored byte size. The call at `0x0c1a7f9a` passes that PCM pointer and byte capacity **`(full_bytes / channels) >> 1`** to the downlink worker. The following C-like sketch starts at the output side and omits the preparation of its input.

```c
uint8_t *half = base + (callback_buffer == base ? 0 : full_bytes >> 1);
uint32_t mono_bytes = (full_bytes / channels) >> 1;
// Local downlink worker writes PCM to half, with mono_bytes as capacity.

if (output_hook != NULL) {
    output_hook(half, mono_bytes);
} else if (channels == 2) {
    uint32_t *pcm = (uint32_t *)half;
    for (size_t i = full_bytes >> 4; i != 0; ) {
        --i;
        uint32_t word = pcm[i];
        pcm[2*i+1] = word;
        pcm[2*i]   = word;
    }
}
return callback_byte_count;
```

- **Hook first:** At `0x0c1a7f9e..0x0c1a7fb0` a non-null hook from slot `0x2013bf7c` receives the output pointer and the same byte-capacity calculation. It returns directly to the callback's common return path at `0x0c1a7fb2`; the hook's own processing is not inferred.
- **Two lanes only without the hook:** At `0x0c1a7fc6..0x0c1a7fea`, `full_bytes >> 4` is the count of mono 32-bit words in one half for two output lanes. The loop walks backwards, reads each word once and stores it at offsets `8*i+4` and `8*i`. Reading from the end preserves the unread mono data during in-place expansion. The callback returns its incoming byte count, not the number of copies.

The preceding direct EQ path can produce signed 24-bit samples by `SSAT` at `0x0c0e1d74` and a word store at `0x0c0e1d7c`. The duplication path adds no shift, gain, rounding or clipping. Nothing here establishes a second independent audio channel or an observed playback mode.

Run `python3 -B analysis/verify_main_call_pcm_output.py unpacked.bin` with Capstone 5. The checker verifies the stock hash, the branch operands and four disjoint Main XIP literal spans totaling 32 bytes. No firmware or device is run.

# Local prompt playback: volume index and stream setup

English | [Русский](xip-prompt-playback-config.ru.md) · [Prompt source and rate](xip-prompt-source-records.md) · [Codec HAL volume and stream setup](xip-codec-hal-labels.md)

In **1.1.0.90**, prompt source/rate selection and the local playback volume index are separate. The volume decision beginning at `0x0c1abd2c` checks a bitmap **before** its fallback branches. That ordering changes which stock index some requests use. The stream config also supplies two different byte counts: **512 bytes of decode scratch** and **2,048 bytes of DMA backing**.

This C-like reconstruction covers the ordinary local setup, not the resource resolver, decoder internals or remote playback. Redundant comparisons shadowed by the bitmap are omitted from the pseudocode.

```c
// V is the six-byte volume-index bank at 0x200ce1d4.
uint8_t select_index(uint32_t request) {
    uint32_t id = request & ~0xff00u;
    uint32_t d = id - 0x47u;
    if (d <= 23 && ((0x00800763u >> d) & 1u))
        return V[1];
    if (id == 0x4a || id == 0x5b || id == 0x5c)
        return V[1];
    if (id == 0x52 || id == 0x57)
        return V[2];
    if (id == 0x44)
        return V[5];
    if (id == 0x45 || id == 0x46 || id == 0x54)
        return V[3];
    if (id == 0x42 || id == 0x43 || id == 0x56)
        return V[4];
    if (id == 0x59 || id == 0x5a)
        return V[0];
    if (id == 0x55)
        return read_u8(0x2010934a);
    if (id == 0x53)
        return read_u8(0x20107abc);
    return 8;
}

// Ordinary configuration after source and rate selection.
Config cfg = {0};
cfg.rate = selected_rate;
cfg.channels = 1;
cfg.bit_width = 24;
cfg.device = 3;
cfg.path = 12;
cfg.volume_index = select_index(request);
cfg.callback = 0x0c1aab69;  // Thumb pointer
scratch_len = 512;
scratch_ptr = local_audio_alloc(scratch_len);
cfg.dma_bytes = 2048;
cfg.dma_ptr = local_audio_alloc(cfg.dma_bytes) & ~0x04000000u;
af_stream_open(3, 0, &cfg);
```

See also: [Local prompt sample worker](xip-prompt-sample-worker.md).

See also: [Prompt playback rate from a saved 12-byte record](xip-prompt-rate-config.md).

See also: [Prompt stream: start, fade and stop](xip-prompt-stream-lifecycle.md).

## Effective volume-index sources

Values in the last column are the stock initialized bytes, not gains in dB. The two other RAM sources are read at setup time; their contents are not inferred from nearby initializers.

| Normalized IDs on this path | Source | Stock index |
| --- | --- | ---: |
| `0x47, 0x48, 0x4c, 0x4d, 0x4f, 0x50, 0x51, 0x5e` (bitmap); `0x4a, 0x5b, 0x5c` (fallback) | `0x200ce1d5` | 5 |
| `0x52, 0x57` | `0x200ce1d6` | 4 |
| `0x44` | `0x200ce1d9` | 8 |
| `0x45, 0x46, 0x54` | `0x200ce1d7` | 6 |
| `0x42, 0x43, 0x56` | `0x200ce1d8` | 11 |
| `0x59, 0x5a` | `0x200ce1d4` | 3 |
| `0x55` / `0x53` | `0x2010934a` / `0x20107abc` | Live RAM value |
| Other IDs reaching this block | Immediate constant | 8 |

The fallback range check at `0x0c1abefa` tests `0x4f..0x52`, but the bitmap check at `0x0c1abd3a..0x0c1abd42` has already selected index source `0x200ce1d5` for `0x4f..0x51`. Likewise the later `0x4c..0x4d` check does not change the bitmap result. This table describes configuration choices only, not whether an ID has a playable asset.

## How the index and buffers are used

- **Field layout.** The configuration starts at stack +`0x24`. The two halfword stores at `0x0c1abd18` and `0x0c1abd28` set channel count 1, bit width 24, device selector 3 and path code 12 at config offsets +`0x0c..0x0f`. The volume index is config byte +`0x17`. The callback is +`0x18`, and the DMA pointer and size are +`0x1c` and +`0x20`. These fields specify the requested local output format, not the source clip's precision or a physical output path inferred from code 12.
- **Two allocations.** The local allocation calls at `0x0c1abd62` and `0x0c1abd6a` receive 512 and 2,048 bytes respectively. The callback at `0x0c1aab68` reads the saved scratch pointer and byte count, clears that scratch at `0x0c1aaba8`, and passes it to the SBC wrapper at `0x0c1aac4e`. Only the second allocation supplies the DMA pointer, after bit 26 is cleared. Neither byte count is a measured prompt duration.
- **Second DAC.** The ordinary path from `af_stream_open` at `0x0c1abd7c` uses stream 3 and playback direction 0. For device selector 3, AudioFlinger packs the volume byte as `(index << 1) | 1` at `0x0c1a4cea..0x0c1a4d10` and passes it onward at `0x0c1a4d1a`. The second-DAC setup at `0x0c09ecd8` shifts it back right by one before calling the DAC table getter at `0x0c09ef0e` when volume work is selected. This identifies the configuration sink, not the actual gain or sound level on a device.

## Exact data spans

| Unpacked file range | Checked data |
| --- | --- |
| `0x193eb4..0x193ec8` | Selection bitmap, first volume source pointer, callback pointer, scratch pointer location and scratch count location. |
| `0x194024..0x194028` | RAM volume source pointer for `0x53`. |
| `0x194038..0x19404c` | Five fallback pointers into the six-byte volume-index bank. |
| `0x194050..0x194054` | RAM volume source pointer for `0x55`. |
| `0x244158..0x24415e` | Six stock indices in RAM address order: 3, 5, 4, 6, 11, 8. |

Run `python3 -B analysis/verify_xip_prompt_playback_config.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_prompt_playback_config.py) pins the digest, verifies the order and targets of the branches, checks both buffer arguments and validates the selected second-DAC data path. It does not execute the image or access a device.

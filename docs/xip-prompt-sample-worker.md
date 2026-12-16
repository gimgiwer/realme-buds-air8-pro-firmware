# Local prompt PCM: backward expansion and zero gates

English | [Русский](xip-prompt-sample-worker.ru.md) · [Local playback configuration](xip-prompt-playback-config.md) · [Prompt source and rate](xip-prompt-source-records.md)

The **1.1.0.90** local prompt callback `0x0c1aab68` expands signed 16-bit decoder samples into 32-bit words carrying values in the 24-bit numerical range. The checked loop works backwards so it can reuse the output buffer. This is format conversion, not an attenuation factor. Two separate output decisions can leave zero samples even when the decoder reports the full requested amount.

The pseudocode covers the full-result branch after the callback's initial output clear. The predicate called at `0x0c1aac66` is left opaque; only its use in this local control flow is asserted. The shorter-result path, compressed data processing and actual playback are outside this reconstruction.

```c
// Full decoder result in the checked local prompt callback; n is the DMA half size.
uint32_t finish_full_prompt(uint8_t *out, const uint8_t *scratch,
                            uint32_t n, uint32_t decoded_count) {
    uint32_t compact = n / 2;
    uint16_t flags = read_u16(0x200ce1c4);
    if ((flags & 0x6000u) == 0x6000u || local_predicate() != 0)
        copy_bytes(out, scratch, compact);               // 0x0c1aac74
    else
        zero_bytes(out, compact);                       // 0x0c1aad22

    for (int i = (int)(n / 4) - 1; i >= 0; --i) {
        int32_t s16 = load_s16_le(out + 2 * i);
        store_s32_le(out + 4 * i, s16 * 256);            // 0x0c1aac82..0x0c1aac8c
    }

    if (read_u32(0x200ce1c0) == 0x55 && read_u8(0x2010934a) == 0)
        zero_bytes(out, n & ~1u);                       // 0x0c1aaca6
    return decoded_count;
}
```

See also: [Local prompt gain targets](xip-prompt-playback-fade.md).

## Bounds and branch effects

- **One normal half-buffer.** Setup sets DMA size to 2,048 bytes and installs the Thumb callback `0x0c1aab69`. AudioFlinger copies the size into its stream state, halves it at `0x0c1a59ae`, and calls the stored callback at `0x0c1a59b6` with **1,024 bytes** on the checked playback route. The prompt callback requests half of that size from its decoder and tests for a full result. The ordinary expansion starts at index 255, reads signed halfwords from byte offsets 510 down to 0, and writes words from offsets 1,020 down to 0. It reads no more than 512 compact bytes and writes exactly 1,024 output bytes on that branch. Backward traversal keeps the wider stores from overwriting unread lower halfwords.
- **Copy or clear before widening.** Setup saves the request flags masked by `0x6000` at `0x0c1abc46`. The output worker copies the compact data if both bits are set, without calling the predicate. Otherwise it copies only on a nonzero predicate result; a zero result clears the compact span. Both routes converge at `0x0c1aac78`. Thumb sign-extends each halfword, shifts its bits left by 8 and stores a word. The equivalent signed numeric result is sample × 256, in **[−8,388,608, 8,388,352]**, with no clipping in this loop.
- **Override after widening.** The checks at `0x0c1aac92..0x0c1aac9e` test a stored selector word against `0x55` and the same RAM volume-source byte that feeds that ID's [configuration](xip-prompt-playback-config.md#effective-volume-index-sources). When the byte is zero, the callback clears `n & ~1` bytes of output, all 1,024 bytes in the checked case. It returns the saved decoder count at `0x0c1aacc0`; zeroing PCM does not change that count.
- **Separate startup quiet counter.** For the setup branch with low request byte `0x4f`, the code writes **25** to `0x2013c56e` at `0x0c1abc16`. In the fixed-source callback path, the decode call at `0x0c1aace0` runs first. While the counter is nonzero, `0x0c1aad4a..0x0c1aad54` decrements it and clears the requested compact scratch span before the full-result check. This counts up to 25 passes through that counter check, not 25 ms and not a measured silent interval.

## Exact data spans

| Unpacked file range | Checked data |
| --- | --- |
| `0x192de0..0x192df0` | Callback's four state pointers: flags, selector, volume byte and startup counter. |
| `0x193e80..0x193e84` | Setup pointer to that same startup counter. |
| `0x193e88..0x193e8c` | Setup pointer to the halfword holding the masked request flags. |

Run `python3 -B analysis/verify_xip_prompt_sample_worker.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_prompt_sample_worker.py) validates the digest, callback length, sample strides, branch targets, counter use and literal words. No firmware or device is run, and the check does not output audio.

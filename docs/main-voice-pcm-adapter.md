# Main MCU: local voice PCM pair adapter

English | [Русский](main-voice-pcm-adapter.ru.md) · [Call audio](call-audio.md) · [Signed-16 resampler](ram2-resample-recurrence.md)

In **1.1.0.90**, a separate local capture callback writes pairs of upper halfwords to RAM. The direct voice adapter reads **the first halfword of each pair** into its fourth planar input. The code identifies which bits are used, not which physical source produced them.

See also: [Main MCU call PCM output](main-call-pcm-output.md).

## Producer: two 32-bit words become two 16-bit values

Setup at `0x0c07f244` configures stream **4, direction 1** with 16 kHz, two channels, width 32, a buffer at `0x200cf4d0` of 3,840 bytes and Thumb callback `0x0c07f205`; it calls `af_stream_open` at `0x0c07f2b4`. The buffer size is a configuration value, not the size of every callback.

At callback entry `0x0c07f204`, the clear call receives `bytes >> 2` and the loop consumes `bytes >> 3` groups. At `0x0c07f224..0x0c07f238`, each group supplies the halfword at byte offset **6** first and the upper half of the 32-bit word at offset **0** second. The output at `0x200d12d0` advances four bytes per group, while input advances eight. The loop only moves bits; it does not round, saturate or mix the lanes.

```c
// Local little-endian PCM. load16le and load32le return unsigned bits.
clear_bytes(pair, bytes >> 2);
for (size_t i = 0; i < (bytes >> 3); ++i) {
    pair[2*i]   = load16le(in + 8*i + 6);          // high half of word 1
    pair[2*i+1] = (uint16_t)(load32le(in + 8*i) >> 16);  // high half of word 0
}
return bytes;
```

## Two separate consumers of the first halfword

- **Fourth planar input:** The direct adapter `0x0c1001a0` takes the compacted A/B/C sample count divided by three. At `0x0c1001c4..0x0c1001d0` it reads one halfword at a stride of four bytes from `0x200d12d0`, then copies that sequence into the fourth planar buffer `0x200ff104` at `0x0c10020a..0x0c10020e`. The four pointers at file `0x2060a0` are ordered A, B, C, then this sequence. The separate D pointer is not one of those four. See [the normal voice input path](call-audio.md#which-samples-reach-elevoc).
- **Selected mono replacement:** On the traced branch from the four-lane capture entry, a nonzero byte at `0x200ce6d6` allows `0x0c0ffd5c..0x0c0ffd6c` to take the first halfword of each of the initial 240 pairs. It writes contiguous halfwords to `0x200fe33c`; the copy request at `0x0c0ffd74` uses **480 bytes** and the count store at `0x0c0ffd7a` reports **240 samples**. This branch is separate from selecting the fourth input, and is not proof that the flag was active during a call.

Consequently, both shown readers select the upper half of **producer word 1** rather than averaging the pair or choosing producer word 0. No claim follows about other readers, the physical signal source, or real playback and capture.

Run `python3 -B analysis/verify_main_voice_pcm_adapter.py unpacked.bin` with Capstone 5. The checker verifies the stock hash, the copy loops and five disjoint pointer spans totaling 40 bytes. It neither runs the firmware nor reads from a device.

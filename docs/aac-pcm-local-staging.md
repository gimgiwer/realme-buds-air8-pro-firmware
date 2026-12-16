# CP slot 4: local AAC PCM output adapter

English | [Русский](aac-pcm-local-staging.ru.md) · [Earlier SBC/AAC audio helpers](sbc-aac-kernels.md) · [MCU PCM handoff](codec-pcm.md)

The AAC overlay's local adapter converts an output capacity in bytes to 16-bit slots, writes a PCM byte count to the output descriptor, and folds one interval of raw return codes into a single code. This is the output-side suffix of the adapter entered at `0x00201a58`, on the path from `0x00201a74` through the return at `0x00201aaa`.

See also: [AAC PCM: two views of the output byte count](aac-pcm-info-bridge.md).

## Capacity and output size

The instruction at `0x00201a5e` saves the adapter's third argument as the descriptor pointer. In the suffix, the load at `0x00201a74` reads the word at descriptor offset `0x04`. At `0x00201a7a`, a logical shift right by one divides this byte capacity by two, discarding the low bit. The call at `0x00201a7e` passes the buffer pointer at offset `0x00` and the resulting number of halfword slots. For example, 4,096 bytes become 2,048 slots. No division by a channel count occurs here, so the argument is not a count of PCM frames.

The second call, at `0x00201a86`, gets an info pointer through the veneer at `0x00201948`. The two-word load at `0x00201a94` reads the words at info offsets `0x04` and `0x08`. The multiply at `0x00201a98` and left shift at `0x00201a9c` form twice their product, keeping the low 32 bits. The store at `0x00201aa0` writes that value to descriptor offset `0x08` before the return code is selected. The two info fields are left unnamed; the multiply does not establish order, channel assignment, or a valid output length for every backend result.

## Checked C-like reconstruction

The function and struct names below are local labels. `forwarded` is the fourth argument sent to the stage call; how the adapter obtains it is outside this check.

```c
struct pcm_output {
    uint8_t *buffer;
    uint32_t byte_capacity;
    uint32_t byte_count;
};  // Field offsets shown for the firmware's 32-bit target.

uint32_t pcm_suffix(void *state, struct pcm_output *out, uint32_t forwarded) {
    uint32_t raw = stage_pcm(state, out->buffer, out->byte_capacity >> 1, forwarded);
    const uint32_t *info = pcm_info(state);
    out->byte_count = (info[1] * info[2]) << 1;
    return (raw - UINT32_C(0x4000)) < UINT32_C(0x1000) ? UINT32_C(0x4000) : raw;
}
```

The subtract and unsigned comparison at `0x00201a8c` and `0x00201a90` use the lower 32 bits of the difference. The load, multiply, shift and store preserve those comparison flags until the conditional selection at `0x00201aa2`. Thus the inclusive raw range `0x4000`–`0x4fff` returns `0x4000`, while `0x3fff`, `0x5000` and other values outside that range are unchanged. The worker's call at `0x00201386` checks the result against zero at `0x00201390`; these instructions do not define meanings for individual nonzero codes.

**Reproduce:** `python3 -B analysis/verify_aac_pcm_local_staging.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_aac_pcm_local_staging.py) pins the image digest, checks the slot-4 overlay and the instruction sequence, and exercises the arithmetic in isolation. It does not execute the firmware or inspect input preparation or the decoder core. No byte-map annotations or roots are added.

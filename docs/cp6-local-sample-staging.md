# CP slot 6: reconstructed LLAC sample packing

English | [Русский](cp6-local-sample-staging.ru.md) · [Earlier integer sample conversion](cp6-synthesis-state.md) · [MCU PCM handling](codec-pcm.md)

The local LLAC packer at `0x00209e14` reads two contiguous planes of signed 32-bit work words. It writes one word from each plane per output pair, either as low halfwords or as complete words. This is packing after sample conversion, not another quantizer or a physical left/right assignment.

## Inputs from the local decoder

The call at `0x00208ce6` enters `0x00209a70`. The function saves its original output pointer at `0x00209a8a` and obtains the decoder state through the pointer at `0x2014b464`. On the LLAC route, `0x00209d90..0x00209d98` sets up the staging address `state + 0x144c`, then `0x00209da4` clears 1,920 bytes there. The nominal call at `0x00209db0` receives that staging address. The prefill is a separate step, not evidence that the decode writes every staging word in all conditions.

For the ordinary nonempty path, the packer reads N, the number of words per plane, from `state + 0x1444` and checks the format word at `state + 8`. At `0x00209e1e` it gets the second plane by adding `4N` bytes to the first. The names A and B describe this local order only.

## Checked C-like reconstruction

The helpers `put16le` and `put32le` write raw bit patterns in little-endian order. The work planes use 32-bit words even on the halfword output branch.

```c
size_t pack_pcm(uint8_t *dst, const uint32_t *a, size_t n, unsigned format) {
    const uint32_t *b = a + n;
    if (format == 16) {
        for (size_t i = 0; i < n; ++i) {
            put16le(dst + 4*i,     (uint16_t)a[i]);
            put16le(dst + 4*i + 2, (uint16_t)b[i]);
        }
        return 4*n;
    }
    for (size_t i = 0; i < n; ++i) {
        put32le(dst + 8*i,     a[i]);
        put32le(dst + 8*i + 4, b[i]);
    }
    return 8*n;
}
```

The exact comparison at `0x00209e1c..0x00209e26` sends selector 16 to `0x00209eb0`. Its inner loop at `0x00209ec2..0x00209ed6` loads two full words and writes their low 16 bits, A then B. The other loop at `0x00209e3a..0x00209e4e` writes both words unchanged. The byte counts come from the shifts at `0x00209e22` and `0x00209e50` and return through `0x00209ac8`. These stores do not mix the planes or enforce a 24-bit range on the full-word path.

**Reproduce:** `python3 -B analysis/verify_cp6_local_sample_staging.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp6_local_sample_staging.py) verifies the image digest, buffer provenance, loop operands and returned byte counts without executing the firmware. No byte-map annotations or roots are added.

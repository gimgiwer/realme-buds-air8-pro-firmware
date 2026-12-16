# Main XIP: stored input-path records and ANC-assist word grouping

[Русский](xip-input-path-config.ru.md) · [Earlier lookup witnesses](xip-codec-hal-labels.md#input-path-and-channel-volume) · [Ordinary voice capture](call-audio.md)

The stock table has seven path keys, not seven microphones. A full record word, its low-20-bit mask, and the number of set bits in that mask are different values. The linked ANC-assist code uses the mask and count in a local buffer projection; this is static evidence from firmware 1.1.0.90, not observed routing or a physical input map.

See also: [ANC assist: rate checks and input groups](xip-assist-rate-dispatch.md).

## Initial records and two returns

The initialized data view starts at file `0x23e104` and address `0x200c8180`. Thus table address `0x200ce334` maps to file `0x2442b8`. Each eight-byte record has the key byte at +0, three stored zero bytes at +1 through +3, and one 32-bit word at +4. The zero bytes have no assigned meaning here. These are initial-image values, not a readback of live state.

| File row | Key | Full initial word | Low 20 bits | Set bits in low 20 |
| --- | ---: | --- | --- | ---: |
| `0x2442b8` | 1 | `0x00380007` | `0x00080007` | 4 |
| `0x2442c0` | 5 | `0x00000003` | `0x00000003` | 2 |
| `0x2442c8` | 4 | `0x00300001` | `0x00000001` | 1 |
| `0x2442d0` | 8 | `0x00380007` | `0x00080007` | 4 |
| `0x2442d8` | 9 | `0x00340001` | `0x00040001` | 2 |
| `0x2442e0` | 10 | `0x0030001f` | `0x0000001f` | 5 |
| `0x2442e8` | 11 | `0x00300003` | `0x00000003` | 2 |

The getter at `0x0c09749c` returns the full +4 word after matching the key byte. The getter at `0x0c0974e8` scans the same seven records but isolates the low 20 bits and counts them at `0x0c09750e..0x0c09751c`. For example, on initial key 8 the full word contains six set bits, but the count-returning function reports four. The functions therefore do not count all flags in the full word. This pass does not assign meanings to the higher bits.

## What ANC assist keeps and copies

To initialize its local state, `0x0c0f6864` calls both lookups with the already-selected key 8, stores two copies of the masked value at `0x200f0f38` and `0x200f0f30`, stores the count at `0x200f0f3c` and `0x200f0f34`, and clears the separate retained mask and count at `0x200f0f40` and `0x200f0f44`. For the pinned initial record this gives an input mask of `0x00080007` and count 4. It does not show which bits were later retained or when a particular processing path ran.

The ordinary capture callback described in [Call audio](call-audio.md) can call local wrapper `0x0c0f627c` at `0x0c1a796a`, then compacting worker `0x0c0f68b4` at `0x0c0f6292`. For complete groups with a consistent retained subset, the worker walks the current mask in increasing bit order at `0x0c0f68ee..0x0c0f6910`. Each set bit in that mask advances the **input ordinal**; the corresponding bit in the retained mask determines whether it writes the word to the next output ordinal. It does not address the sample buffer by the original bit number. At `0x0c0f6912..0x0c0f692a` different strides advance the input and output group starts, and the byte count becomes the old byte count divided by the input count and multiplied by the retained count.

```c
// Consistent complete groups with a retained subset in the local state.
for (int f = 0; f < input_bytes / (4 * in_count); ++f) {
    int i = 0, j = 0;
    for (int bit = 0; bit < 20; ++bit) {
        if (input_mask & (1u << bit)) {
            if (retained_mask & (1u << bit))
                words[f*kept_count + j++] = words[f*in_count + i];
            ++i;
        }
    }
}
output_bytes = (input_bytes / in_count) * kept_count;
```

Synthetic example: three input positions at bit indices 0, 2 and 3, with only 0 and 3 retained, turn groups (10, 20, 30) and (40, 50, 60) into (10, 30) and (40, 60). The input 24 bytes become 16. The copy instructions move 32-bit words. That width is a property of this transfer loop, not a claim about a radio format or measured sample depth.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x07f4c4,0x07f4d0)` | Table and two diagnostic pointers loaded by the full-word lookup. |
| `[0x07f524,0x07f530)` | Separate literal copy for the count lookup. |
| `[0x0de89c,0x0de8b4)` | Six initialization-state pointers consumed by the ordinary assist setup. |
| `[0x0de948,0x0de960)` | Four projection-state pointers and two diagnostic pointers. |
| `[0x2442b8,0x2442f0)` | Seven exact initialized records. |

The projection's terminal diagnostic call at `0x0c0f6944` follows the previously verified `0x0c1b60c0` path rather than continuing into its pointer pool. This removes a false continuation only at that site. The spans add 128 bytes. Run `python3 -B analysis/verify_xip_input_path_config.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_input_path_config.py) pins code and data and checks a synthetic buffer grouping without executing firmware.

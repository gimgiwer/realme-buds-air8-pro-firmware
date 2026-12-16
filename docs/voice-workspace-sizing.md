# Call DSP: nominal XIP and CP workspace sizing

English | [Русский](voice-workspace-sizing.ru.md) · [Voice module registry](voice-module-registry.md) · [Call format and presets](ram1-voice-dsp.md)

Static evidence for stock firmware **1.1.0.90**. File spans are half-open offsets in the unpacked image. Main XIP data pointers in these records use base `0x2c018000`. The two requests are byte counts in the stock setup, not measured memory usage. No device or firmware was run.

## Two 20-byte workspace records

The call-plugin initializer loads the XIP workspace record pointer `0x2c21ecf8` at `0x002077d8` and the separate CP pointer `0x2c21ece4` at `0x002077e8`. The two five-word records at file `0x206cf8` and `0x206ce4` are not module descriptors. Word **+0x00** points to a NUL-terminated name; word **+0x10** is the byte count forwarded to the local workspace callback. The three intervening words are recorded exactly but not assigned meanings.

| Setup | File offset | Name | Words +0x04, +0x08, +0x0c | Request +0x10 |
|---|---|---|---|---|
| XIP | `0x206cf8` | `eve_plugin_xtm_ecns_dc` | `0x01000000, 0x00003a98, 0x0000a000` | `0x00010400` = 66,560 bytes |
| CP | `0x206ce4` | `eve_plugin_xtm_ecns_dc_cp` | `0x01000000, 0x00015f90, 0x0000f000` | `0x0001e000` = 122,880 bytes |

The CP initializer passes the first pointer into the XIP constructor through `0x00207986` and keeps the second for its own setup. XIP loads the byte count at `0x0c107bd0` and calls with selector **0x23** at `0x0c107be6`. CP does the same at `0x002079d0` and `0x002079e0` with selector **0x24**. Both use a two-word request with the byte count first and a pointer result second. The RAM1 setup installs the callback pointer `0x002b2ae9` into the working format record; both selector entries lead to the same ordinary size handoff `0x002b2b62..0x002b2b7c`. The handler forwards the first word as the requested size and stores the returned pointer in the second word. The lower allocator is not part of this trace.

## Nominal alignment and arena arithmetic

On the ordinary setup path, both callers round the returned pointer up to a **16-byte** boundary and clear a **0x174-byte** context there. XIP does this at `0x0c107bf8..0x0c107c46`; CP does it at `0x002079f4..0x00207a38`. Both pass the arena beginning immediately after that context to `0x0c106b38`, explicitly subtracting alignment padding and the context size from the request. This helper sets its initial cursor to the arena base and stores an end pointer **0x100 bytes below** the end of the supplied extent at `0x0c106b3a..0x0c106b48`. No particular use of those last **0x100 bytes** is inferred.

```text
aligned_base = (returned_pointer + 15) & ~15
alignment_pad = aligned_base - returned_pointer
arena_base = aligned_base + 0x174
arena_extent = requested_bytes - alignment_pad - 0x174
nominal_arena_end = arena_base + arena_extent - 0x100
```

If a synthetic returned pointer already meets the alignment, the resulting distance from arena base to its stored end is **65,932 bytes for XIP** or **122,252 bytes for CP**. If the returned pointer ends in **0x3**, these distances are smaller by **13 bytes**. These are arithmetic examples using the stored requests, not observed addresses, peak consumption or a schedule of allocations.

## Code and data spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| `[0x024a40, 0x024a44)` | 4 | XIP workspace record pointer used by the CP initializer. |
| `[0x024a4c, 0x024a50)` | 4 | CP workspace record pointer used by the same initializer. |
| `[0x02b214, 0x02b218)` | 4 | Thumb pointer for CP's workspace context helper. |
| `[0x02b394, 0x02b398)` | 4 | Thumb pointer for CP's shared arena helper. |
| `[0x1a1c4c, 0x1a1c66)` | 26 | Exact CP workspace name and terminating NUL. |
| `[0x1a1c68, 0x1a1c7f)` | 23 | Exact XIP workspace name and terminating NUL. |
| `[0x206ce4, 0x206cf8)` | 20 | Five-word CP workspace record. |
| `[0x206cf8, 0x206d0c)` | 20 | Five-word XIP workspace record. |

The checker verifies **105 newly typed bytes**, the two ordinary callback cases, and the alignment arithmetic without executing firmware.

```sh
python3 analysis/verify_voice_workspace_sizing.py unpacked.bin
```

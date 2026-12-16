# SBC and AAC-LC: overlay data and backend setup

English | [Русский](sbc-aac-data.ru.md) · [CP audio](cp-audio.md) · [Codec operations](codec-operations.md) · [PCM width](codec-pcm.md)

In firmware **1.1.0.90**, newly verified ordinary audio data in CP slots 1 (SBC) and 4 (AAC-LC) consists of **15 referenced diagnostics/name strings, 455 bytes**. An SBC wrapper also copies a separate **32-byte all-unity default** from Main RAM2, not from either slot. The checked workers cross veneers to code outside the unpacked image, so this evidence does not expose their backend internals or prove which DSP windows are used there.

See also: [SBC and AAC nominal audio helpers](sbc-aac-kernels.md).

## Stored descriptor versus working state

All file ranges below are half-open offsets in the unpacked image. Both overlays use the instruction base `0x00200b80` and initialized data base `0x20010300`; the slot number determines the physical image offset.

| Slot | CP text | Initialized data | Stored descriptor | Middle not typed as fields |
| --- | --- | --- | --- | --- |
| 1 SBC | `[0x02b3b8,0x02c090)` | `[0x0509f8,0x050c70)` | `0x050c00` | `[0x050c06,0x050c28)` |
| 4 AAC-LC | `[0x02c098,0x02d138)` | `[0x050c78,0x050f20)` | `0x050eb0` | `[0x050eb6,0x050ed8)` |

- SBC selects its source at `0x0c102b72` and branches from `0x0c102b74` to `0x0c1029d0`; AAC selects its source at `0x0c1029ce`. The call at `0x0c1029d6` copies **112 bytes** to `0x20100300`. The writes at `0x0c1029fc` and `0x0c102a06` then overwrite the first **20 bytes**, before the indirect init call at `0x0c102a0c`.
- The 34-byte middle of either stored record has only one nonzero byte: the word at `+0x14` stores `1`. Thus `[+0x06,+0x14)` is overwritten on this path and `[+0x14,+0x28)` initially survives the copy. A semantic reader for the stored `+0x14` word has not been established. These middle ranges remain untyped in the byte index; zero padding or a flag layout is not inferred.
- The working structures are different objects. SBC init sets two words to **128** at `0x0020111a` and `0x0020111c`, then calls from `0x0020111e` into veneer `0x00201778`. AAC-LC writes **1024** at `0x002010c0` and `0x002010c4`, then calls from `0x002010c8` into veneer `0x00201b40`. Both reach `0x0c1021f8`, where instructions `0x0c102236..0x0c102240` transfer work offsets `+0x10` and `+0x14` to offsets `+0x0c` and `+0x10` of `0x20100270`. The values agree with the staged-sample accounting already documented in [codec operations](codec-operations.md); they are instruction immediates, not an initialized coefficient table, a negotiated rate, or evidence of what the stored descriptor word means.

## Ordinary decoder backend paths

- **SBC:** Calls at `0x00201130` and `0x00201148` each ask the allocator for `0x1500` bytes. The worker’s reset call at `0x00201372` reaches `0x0035e7cc`; for a non-null allocation, `0x0035e7d0..0x0035e7d6` zeroes exactly `0x1500` bytes. This is a work-area extent, not the size of one PCM block. The ordinary decoder call at `0x002012a6` reaches `0x0035e83c`. On the traced branch, `0x0035e88a` loads the address `0x200c5adc`, backed by Main RAM2 bytes `[0x017564,0x017584)`. Two loads and stores at `0x0035e892..0x0035e89c` copy eight binary32 **1.0** words into local configuration whose pointer sits at stack `+8`. The call at `0x0035e8aa` passes that configuration through veneer `0x0035c000` (stored Thumb target `0x000324e9`). The image does not show how the backend uses each of the eight words; they are not classified as an EQ filter or proof of unchanged PCM.
- **AAC-LC:** Init allocates a `0x8000`-byte arena and passes the same length to its initializer at `0x002010d6..0x002010ea`, then stores its handle at `0x2010046c`. It sets the launch byte `0x20100470` and calls from `0x0020110a` into registration veneer `0x00201ba0`; the veneer reaches `0x0c1038a8` with callback `0x00201284`. The callback clears the launch byte at `0x00201294`, checks the retained handle at `0x20100468` and, on this launch branch with a null handle, calls `0x00201964` at `0x00201540`. The call at `0x00201990` goes through `0x002018f8` and calls from `0x00201916` into backend veneer `0x0035c058` (stored Thumb target `0x000333d9`). Separately, `0x0020140a` calls `0x00201a24` for PCM sample information. The helper writes the count as a halfword at output `+4` in `0x00201a3c`; the caller reads it at `0x00201416`. On the non-24-bit branch, `0x00201430` compares it to **1024**. That is an expected count, not a measured playback rate or evidence of a particular window.

## Exact data spans

The overlays contain these ordinary audio labels and diagnostics. Each interval includes its terminating NUL but no following alignment bytes. The witness is the instruction that loads the string address from a literal, not a newly inferred function entry. Neighboring untyped bytes are not added.

| Slot | File interval | Address-load witness | Role |
| --- | --- | --- | --- |
| SBC | `[0x050a34,0x050a54)` | `0x002010d4` | Sample-discard name |
| SBC | `[0x050a54,0x050a66)` | `0x002010d6` | Sample-count diagnostic |
| SBC | `[0x050a68,0x050a7c)` | `0x002011c6` | Init name |
| SBC | `[0x050a94,0x050ab6)` | `0x002011c8` | CP init diagnostic |
| SBC | `[0x050b0c,0x050b22)` | `0x0020139c` | CP decoder name |
| SBC | `[0x050b44,0x050b94)` | `0x00201470` | PCM workspace exhaustion diagnostic |
| AAC-LC | `[0x050c7c,0x050c9f)` | `0x0020107c` | Sample-discard name |
| AAC-LC | `[0x050ca0,0x050cb2)` | `0x0020107e` | Sample-count diagnostic |
| AAC-LC | `[0x050cb4,0x050ccb)` | `0x00201136` | Init name |
| AAC-LC | `[0x050ce4,0x050cf7)` | `0x002011de` | Arena allocation diagnostic |
| AAC-LC | `[0x050cf8,0x050d1a)` | `0x002011d8` | CP registration diagnostic |
| AAC-LC | `[0x050d1c,0x050d3b)` | `0x00201138` | CP init diagnostic |
| AAC-LC | `[0x050d3c,0x050d53)` | `0x0020154c` | Decoder open diagnostic |
| AAC-LC | `[0x050d54,0x050d6d)` | `0x0020159a` | CP decoder name |
| AAC-LC | `[0x050e14,0x050e3d)` | `0x002015a2` | Decoded PCM sample-count discrepancy |

The 15 spans add 206 bytes to SBC and 249 to AAC-LC, beyond the initial 78 typed descriptor bytes in each slot. Including the separate SBC defaults, this report adds **16 disjoint spans / 487 bytes**. The text of these diagnostics does not show whether the branches are taken or whether they correspond to any physical playback mode. No additional initialized DSP window in the slots is proven by this pass.

## Reproduce

Run `python3 analysis/verify_sbc_aac_data.py unpacked.bin` with Capstone 5. Add `--ranges` for the verified four-column TSV. The [checker](../analysis/verify_sbc_aac_data.py) validates the unpacked SHA-256, bounds, exact strings and pointer loads, the copy/set/call witnesses and the eight unity constants, without running the firmware.

# Main MCU: copied call playback EQ template

English | [Русский](xip-call-playback-eq-template.ru.md) · [Selected call EQ sections](xip-audio-state-islands.md#adjacent-ordinary-playback-eq) · [Local call gain](main-call-gain-processing.md) · [Call PCM path](call-audio.md)

Stock **1.1.0.90** copies a 1,020-byte call playback template. Its two EQ headers select **9 or 5 active sections**, while the copied storage has room for **20 slots per header**. The two counts describe different things: copying a zero-filled slot does not compile another filter. This is the local call playback configuration, not the A2DP EQ, a radio codec setting or measured playback.

## Exact copy geometry

At `0x0c1002f8..0x0c100316`, the constructor requests a `0x3fc`-byte block, saves the returned pointer in the slot at `0x200ff304` and, on the non-null branch, copies `0x3fc` bytes to it from `0x2c21e0d4`. The copier veneer at `0x0c1b5710` is the established [local memory-copy entry](ram1-utilities.md). The source is the half-open file span `[0x2060d4,0x2064d0)`; this copy stops **before** the next local name at `0x2064d0`.

The configured rate is tested against exactly 8,000 at `0x0c100392`. The branch at `0x0c1003ee..0x0c1003f8` passes the second header, working base +`0x210`; `0x0c10039c..0x0c1003a2` passes base +`0x24` otherwise. The difference of `0x1ec` bytes is exactly 12 bytes of header plus 20 slots of 24 bytes. The second interval has the same size, ending at copy offset `0x3fc`. This is the stored geometry, not an asserted filter limit for all inputs.

| Checked path | File header | Active count | Copied, inactive full slots |
|---|---|---:|---|
| Other than 8,000 (nominal 16 kHz setup) | `0x2060f8` | 9 | 11 × 24 bytes at `[0x2061dc,0x2062e4)` |
| Exactly 8,000 | `0x2062e4` | 5 | 15 × 24 bytes at `[0x206368,0x2064d0)` |

The selected header flows through `0x0c1b49a4` to `0x0c1b498a` and the EQ initializer `0x0c0e1a20`. At `0x0c0e1a60..0x0c0e1a66` it takes the header count from offset +8. The section loop at `0x0c0e1b6a..0x0c0e1b74` advances the source by 24 bytes and stops at that count. The **624 bytes** in the two inactive intervals are all zero in this image. They are copied storage, not coefficient inputs to this loop.

## Slot suffixes and the local prefix reader

All 14 active slots in the two stock selections have zero words at slot +16 and +20. The checked stock types 2, 3 and 8 read only the fields in the [earlier section census](xip-audio-state-islands.md), so those two words are not inputs to their builder paths. The distinct type-1 arm at `0x0c0e1bb0..0x0c0e1bc6` reads the same offsets into S1 and S2. Its direct builder at `0x0c0e13aa..0x0c0e13ba` writes them at scratch offsets +12 and +16, the b1/b2 entries of its supplied coefficient row. The following state clear does not rewrite these coefficient words. This establishes concrete field positions for that other form, not a type-1 section in either stock preset. The 112 copied bytes here are zero and unused **by these stock types**, not unknown section count or active filter state.

Of the separate 36-byte prefix, this pass assigns only the first two 32-bit words. Setup at `0x0c100370..0x0c100378` also passes the working-copy base to `0x0c0e123c`. Its loads at `0x0c0e127e` and `0x0c0e128a` read prefix +0 as a local state word and +4 as a binary32 scalar input; both file words are zero. The first is stored in the separate local state at +12. For the zero scalar the path at `0x0c0e12be..0x0c0e12e0` uses ×0.05, the [existing exponent proxy](xip-deq-setup-envelope-coefficients.md#header-scales-are-not-the-two-smoothing-coefficients) (exact 1 for zero), then truncates the fused value `1 × 1024 + 0.5` to save halfword **1024**. This describes its initialized local value, not gain applied to the call. The other 28 prefix bytes remain unassigned.

## Checked file spans

| Half-open unpacked ranges | New bytes | Direct evidence |
|---|---:|---|
| `[0x0c9324,0x0c932c)` | 8 | Two prefix-scalar operands, binary32 0.05 and 1024 |
| `[0x0e845c,0x0e8460)` | 4 | Working-copy pointer-slot literal |
| `[0x2060d4,0x2060dc)` | 8 | Two directly read initial prefix words |
| `[0x2061dc,0x2062e4)`, `[0x206368,0x2064d0)` | 624 | Exact copied inactive zero-filled slots |
| For each active slot starting at p in either row, `[p+16,p+24)` | 112 | Two copied zero words per slot, used as raw coefficient fields only on the separate type-1 arm |

The 19 spans add **756 bytes** without counting the previous markers and active fields again. The [offline checker](../analysis/verify_xip_call_playback_eq_template.py) pins the copy, the counted loop, the type-1 alternate reads, the entire classified zero storage and the prefix scalar. It does not execute firmware or use a device.

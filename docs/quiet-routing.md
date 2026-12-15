# PCM quiet flags: media keys, delay and multipoint

English | [Русский](quiet-routing.ru.md) · [PCM tests](codec-pcm.md) · [Multipoint](multipoint.md)

The two PCM tests in **1.1.0.90** have different downstream consumers. The per-device amplitude result can reach the **multipoint A2DP switch request**. The earlier byte-pattern latch contributes to a separate media-key decision and to a delay in an audio-control path. Neither test by itself issues a pause to the phone. Instruction addresses below are Thumb XIP VAs.

## The per-device result can request a handover

1. **Initialization, result and mirrors.** During `a2dp_audio_init`, `0x0c102ab2..0x0c102ab8` zeros 32 bytes starting at `0x20100220`, including all result bytes. Analysis writes the slot result at `0x0c101af8` or `0x0c101b88`; the reader at `0x0c101bdc` returns the byte at `0x20100220 + 0x18 + index` without clearing it. The analysis also calls two setters when the indexed device equals the active A2DP ID: `0x0c077ecc` and `0x0c077f00` copy the same zero or one into `0x200c81b6` and `0x200c81b9` respectively. These are **not** the earlier byte-pattern latch.
2. **Receive-side read.** After a policy check returns nonzero, the packet path at `0x0c14d244` reads the result for that device. A nonzero result branches to `0x0c14d766`, calls `0x0c1a1d90(device, 0x2e, 0)` and rejoins packet processing at `0x0c14d24e`. No edge flag is checked or reset here, and this is not a branch that discards the packet solely because the quiet flag was set.
3. **Additional gates.** Event `0x2e` selects `0x0c1a257e`. It counts nonzero device bytes at +`0x4d` over **three internal slots**, requires the count to exceed one, checks the requested slot against the active A2DP ID at `0x2011e054 + 0x453`, and requires another nonzero predicate at `0x0c124e10`. Only then does it call `app_ibrt_if_switch_streaming_a2dp` at `0x0c11f830`. The named wrapper repeats the multi-stream check and requires no selected or counted SCO stream before posting a callback. This is a request to consider a handover, not proof that focus changes on every quiet interval or that an AVRCP pause is sent.

The result byte is updated at classification boundaries, whereas the reader tests its current **level**. The two mirrors have copied initial values of 1 in the main data section. The 32-byte initialization above does not overwrite the mirrors; the mirrors and the per-slot result should not be assumed identical at all times.

## The separate byte-pattern latch starts at 1

The main data image initializes `0x200c81b7` to **1** (file offset `0x23e13b`). A nonmatching byte clears it and the counter at `0x200ce667`. The 15-buffer count from a cleared state is therefore not a condition the stock initializer itself waits for. The PCM consumer at `0x0c102f22` does not branch on the routine's return: the next instruction overwrites r0. Other code reads the latch as follows:

- **Media-key gating:** The getter at `0x0c077f30` is used by predicates `0x0c081a2c` and `0x0c081aac`, which also test device state and other conditions. A nonzero result from the former can allow a requested **pause** (`0x46`) at `0x0c081ef8` after the surrounding gates; the false branch can schedule a 1,000-unit retry at `0x0c081f14`. The latter predicate can inhibit a requested **play** (`0x44`) at `0x0c081c5a`. Both key paths lead via `0x0c081bdc` toward [AVRCP handling](gesture-settings.md), so those numbers are **key codes**, not equal-numbered prompt IDs. These are decisions within separate callers, not the byte-pattern routine issuing requests itself.
- **Audio-control delay:** The accessor at `0x0c077f18` returns the latch XOR 1 when its preliminary check succeeds, otherwise zero. The caller at `0x0c0eabc0`, when reached and the accessor returns nonzero, calls `0x0c1aa5a8` and requests a scheduler wait with argument 200 before rejoining the same media-post path used when the accessor returns zero. This is an extra conditional wait, not evidence that quiet PCM enters a hardware sleep mode.

Run `python3 analysis/verify_quiet_routing.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_quiet_routing.py) checks initialization and instruction anchors without executing firmware or interacting with an earbud. No observed handset response or hardware power transition is claimed.

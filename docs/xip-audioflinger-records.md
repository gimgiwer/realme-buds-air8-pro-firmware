# AudioFlinger: three mutexes, two threads and a separate name lookup

English | [Русский](xip-audioflinger-records.ru.md) · [Worker signals](xip-voice-dsp-labels.md) · [RTOS descriptors](rtos-threads.md)

The stock 1.1.0.90 setup at `0x0c1a4970` checks three independent mutex handles and two thread handles. The order of the stored records differs from the order of the checks. The adjacent six-word table holds operation **names**, not worker addresses.

## Handle checks and creation order

For each mutex, a nonzero handle skips the corresponding creation call. Otherwise the setup passes a 16-byte record to `0x0c1acce8` and stores the return value in that handle slot. The four words are a name pointer, 11, 0 and 0. No mutex behavior is inferred from 11 here. In the all-zero initial case the code takes these branches in order:

| Order | Name | Record in file | Handle slot | Creation call |
| ---: | --- | --- | --- | --- |
| 1 | audioflinger_playback_mutex | `0x20ba2c` | `0x20136d28` | `0x0c1a4a14` |
| 2 | audioflinger_cap_mutex | `0x20ba0c` | `0x20136d20` | `0x0c1a4a24` |
| 3 | audioflinger_mutex | `0x20ba1c` | `0x20136d24` | `0x0c1a4a0a` |

The common path at `0x0c1a498c..0x0c1a4992` passes the third handle and an all-ones wait argument to the acquire wrapper. The two checked exits call the release wrapper at `0x0c1a49f6/0x0c1a4a68`. This does not imply that the other two handles guard the same work.

The thread routine at `0x0c1acc3c` splits a 40-byte record into a 4-byte entry and 36-byte attributes. That is why the attribute addresses in the RTOS report are four bytes after these record starts. Setup tests the general worker first. Whether it already exists or is newly requested, the next check is the capture handle. These are conditional requests, not proof of successful creation.

| Worker | Record in file | Entry word | Handle slot | Stack base | Size | Priority |
| --- | --- | --- | --- | --- | --- | ---: |
| audio_flinger | `0x20ba64` | `0x0c1a5ae5` | `0x20136d1c` | `0x20139570` | `0x2800` | 48 |
| audio_flinger_cap | `0x20ba3c` | `0x0c1a5b25` | `0x20136d18` | `0x20136d70` | `0x2800` | 40 |

## Why the next six pointers are not a handler table

The helper at `0x0c1a8120` uses an unsigned comparison with 5. Values 0–5 index the names [OPEN], [CLOSE], [SETUP], [RESTART], [CLOSEALL] and [CLOSEMEDIA] in that order. Larger values return the previously indexed [N/A] string. At the call at `0x0c0ff6d2`, the returned pointer is overwritten on both checked branches: one prepares a local record, the other returns −1. This lookup neither calls an operation nor proves that the label is displayed or logged.

## Checked file spans

The mutex names, mutex attributes, thread records and six label pointers fill four consecutive ranges from `0x20b9c4` to `0x20baa4` exclusive: **72 + 48 + 80 + 24 bytes**. The six strings occupy `[0x1a58a4,0x1a58e1)` including internal alignment and the last terminator. Four ranges of literal pointers add 48 bytes: `[0x18ca80,0x18ca8c)`, `[0x18ca98,0x18cab0)`, `[0x18cab4,0x18cab8)` and `[0x190130,0x190138)`. Together this adds **333 bytes**. The existing thread names and fallback are not counted again.

Run `python3 -B analysis/verify_xip_audioflinger_records.py unpacked.bin`. The [checker](../analysis/verify_xip_audioflinger_records.py) reads the pinned image and checks the instructions with Capstone 5. It does not execute the firmware.

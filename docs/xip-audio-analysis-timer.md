# Audio analysis: why 1,000 does not start this timer

English | [Русский](xip-audio-analysis-timer.ru.md) · [Analysis mutex](xip-playback-sync-records.md) · [RTX timer queue](rtx-timer-callback-queue.md)

Stock **1.1.0.90** contains a record named `AUDIO_ANALYSIS_CHECK_TIMER`. All five direct calls to the local start function found in the main XIP region before the sensor image pass **1,000**. That is the value that **skips** the timer start, not a one-second timeout. There is also a distinction between the address passed to the timer creator and the value stored at that address.

## Five direct callers, one skipped call

The entry at `0x0c125b6c` preserves its first argument in r5 and its second in r6. After resetting local state it compares r6 with 1,000 at `0x0c125bb2`. The intervening loads and stores preserve the comparison flags. In particular, the first argument's low halfword goes to `0x2010515c` at `0x0c125bba` for **either** outcome.

| Second argument set to 1,000 | Direct call |
| --- | --- |
| `0x0c103cae` | `0x0c103cb4` |
| `0x0c103dcc` | `0x0c103dd2` |
| `0x0c104378` | `0x0c10437c` |
| `0x0c12a54c` | `0x0c12a552` |
| `0x0c1a8a9e` | `0x0c1a8aa4` |

On equality the branch at `0x0c125bc8` goes to `0x0c125bd8`, releases the analysis mutex and returns zero. Only on inequality does the code store the first argument as a full word at `0x201051e8` and call `0x0c1ad398` with the handle from `0x201051e4` and the supplied interval. This is not a stop operation and says nothing about an already running timer.

## What the timer would receive

On the creation path in `0x0c125ae0`, a zero handle leads to `0x0c125b3a`. The code loads **the address** `0x201051e8` into r2, without reading its contents. It passes the five-word descriptor to `0x0c1accd8` with type zero. The first descriptor word is the odd callback pointer `0x0c125ee1`. The adapter loads it into r0 and advances the descriptor pointer by four, leaving r2 unchanged.

The RTX service pointer loaded at `0x0c1ad388` selects `0x0c1ad0f4`. Its ordinary successful path saves r0 and r2 in r5 and r7, then stores that pair at timer offsets +`0x18` and +`0x1c` at `0x0c1ad122`. The tick worker offers the pair to the [timer queue](rtx-timer-callback-queue.md) at `0x0c1ad0c8`. Both consumer branches, at `0x0c1ad2d2` and `0x0c1ad30c`, load the callback into r3 and the queued **word itself** into r0 before calling r3.

The expiry code at `0x0c125ee0` saves r0 in r4 and reads the unsigned halfword at `0x2010515c` into r5. At `0x0c125ef8` it compares the full registers. The registered argument `0x201051e8` is larger than every unsigned halfword. With this unchanged pair and ordinary queue delivery, the comparison therefore takes the return path. Writing a value to the word at that address does not replace the queued argument. This is a local statement about this record, not a claim that no other code can call the entry or that the timer was observed running.

## Checked file spans

Offsets refer to the unpacked image. The mutex pointers already covered by the [sync report](xip-playback-sync-records.md) are not counted again.

| Half-open range | Evidence |
| --- | --- |
| `[0x10db4c,0x10db50)` | Timer handle slot |
| `[0x10db64,0x10db6c)` | Argument address and record reference |
| `[0x10dbe4,0x10dc1c)` | Start state, label, timer and reset references |
| `[0x10df10,0x10df20)` | Expiry halfword address and diagnostic operands |
| `[0x195168,0x19516c)` | Kernel state pointer |
| `[0x195394,0x195398)` | Timer creation service entry |
| `[0x1a332c,0x1a3347)` | Timer name including terminator |
| `[0x1aa58c,0x1aa5ae)`, `[0x1aa5b0,0x1aa5d8)` | Start and expiry labels including terminators |
| `[0x207bf0,0x207c04)` | Timer record |

## Reproduce

The [checker](../analysis/verify_xip_audio_analysis_timer.py) matches the unpacked digest, enumerates direct Thumb BL encodings only in `[0x05bc6c,0x1c8e10)`, checks the five call windows, creation, queue transfer and the full unsigned halfword range. It does not execute the image or count indirect calls.

```sh
python analysis/verify_xip_audio_analysis_timer.py unpacked.bin
```

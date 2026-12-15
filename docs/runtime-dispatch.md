# Runtime dispatch: audio mailbox and volume reporting (1.1.0.90)

English | [Русский](runtime-dispatch.ru.md) · [Key dispatch](key-dispatch.md) · [Gesture settings](gesture-settings.md) · [Playback gain](audio-gain.md)

A volume gesture can cross **two separate mailboxes**: one for audio work and one for the Bluetooth volume report. The audio mailbox is not the application key mailbox. A local volume step is also not necessarily a change of one in the absolute-volume value reported to the phone.

## The audio mailbox

Addresses below are virtual unless marked as unpacked file offsets. The descriptor at file `0x206520` names `app_audio_thread` and points to `0x0c100f75` (Thumb entry). Initialization at `0x0c101030` builds the mailbox using the descriptor at file `0x2064e4`, stores its handle at `0x200ff5fc`, starts the thread, and stores the thread handle at `0x200ff600`.

| | Application key path | Audio path |
| --- | --- | --- |
| Mailbox handle address | `0x200f862c` | `0x200ff5fc` |
| Pool capacity and block size | 20 × 48 B | 20 × 44 B |
| Handler table | `0x200f8634`, 21 slots | `0x200ff604`, 4 slots |
| Module index within a block | `+0x0c` | `+0x0c` |
| Argument passed to handler | `block + 0x14` | `block + 0x10` |

Both use the same mail wrapper: `0x0c1acddc` creates a pool and a queue of four-byte references, not an array of inline payloads. Audio publication at `0x0c100fb4` fills the first three words from the current thread, zero and a time-like getter respectively. Then it copies seven words at `+0x0c..+0x24` and passes the block to `0x0c1ace5c`. The successful consumer reads status `0x20`, checks the module is ≤3 and the pointer nonzero, calls it at `0x0c100fa0`, then returns the block at `0x0c100fa6`. The same return occurs if the module or pointer check fails. The callback operates on the mail block until it returns.

## Gesture-to-volume route

1. **Entry.** The gesture callbacks at `0x0c14e2ac` and `0x0c14e2b8` move the supplied callback argument to `r2` and pass operation 1 or 2 with `r1=0` to `0x0c1a7154`. The producer checks readiness byte `0x2013be1e`. It uses module 2 and a payload whose first word is `0x00050000`; operation, value and optional completion pointer follow at payload `+4/+8/+0x0c`. Here the payload’s subtype is 5, distinct from module 2 and operation 1 or 2.
2. **Inline or queued.** The current thread ID from `0x0c1aee78` is compared to the handles returned by `0x0c1a4964` and `0x0c101080`. If either matches, `0x0c1a719a` calls the volume worker inline. Otherwise `0x0c1a718e` publishes to the mailbox. Both success paths return zero in the producer; that does not attest to a later volume report.
3. **Dispatch.** Initialization at `0x0c1a77a0` registers module 2 with Thumb pointer `0x0c1a74f5` through `0x0c101068`. The entry extracts bits 16–23 of the first payload word and dispatches through the byte table at `0x0c1a752c`. Entry 5 is offset byte `0x82` (table base `0x0c1a7530`), which resolves to `0x0c1a7634` and calls `0x0c1a6fe0`. This is the same worker as the inline route.
4. **Worker.** The worker reads a byte at payload `+4`. Operation 0 consumes the signed byte at `+8` and calls `0x0c1aa17c` then `0x0c1aa14c`. Operations 1 and 2 call `0x0c1aa328` (increase) and `0x0c1aa518` (decrease), followed by two update helpers. The optional pointer at payload `+0x0c` is called at `0x0c1a700e` only if it is non-null and the step routine's result is not `0xff`. The argument is that result, not a notification timestamp; on the traced A2DP path the step returns the selected slot byte (e.g. `0x0c1aa21e..0x0c1aa238`).

## Local steps and absolute values

In the A2DP branch of the increase/decrease routines, a nonzero step selector makes the change in **local levels**, saturating at 16 or 0. See `0x0c1aa1fe`, `0x0c1aa282` and `0x0c1aa3f2..0x0c1aa3fe`. The separate zero-selector branches at `0x0c1aa28a` and `0x0c1aa474` step the **absolute** value by one, saturating at 127 or 0. The entry thunks used by this gesture set the selector to 1. This is a distinction in the A2DP branch, not a claim about the separate call-audio branch.

- Local level `L` maps to `floor((127 × L + 8) / 16)` for 0–16. At `0x0c151de4` the routine uses signed halfword multiply-accumulate and extracts bits 4–11; values above 15 take the 127 endpoint. Absolute values for local levels 0 through 16 are **0, 8, 16, 24, 32, 40, 48, 56, 64, 71, 79, 87, 95, 103, 111, 119, 127**.
- Absolute value `A` maps back to `floor((16 × A + 63) / 127)` for 0–127. The implementation at `0x0c14a864` uses multiplier `0x02040811` and a high-word correction, with explicit zero and upper-end branches. All 128 inputs match the formula. Thus an absolute step from 63 to 64 does **not** change local level 8.
- `a2dp_volume_set_local_vol` (`0x0c14aba0`) stores the mapped absolute value at live device offset `+0x69`. The saved-record helpers keep local and absolute values separately at offsets `+0x3d/+0x40` (write sites `0x0c141f50` and `0x0c141f7c`); they run after a successful record lookup and only write if the value changes. These levels are integers, not dB. The [DAC volume table](audio-gain.md) is a later mapping.

## The separate Bluetooth report

The volume worker's second update helper leads to `0x0c14ac80`, which checks slots 0, 1 and 2 through `0x0c14ac20`. On the qualifying route, `0x0c14ac68` passes callback `0x0c14a77d` to `0x0c152280`. That publisher uses mailbox handle `0x2011e768` and writes message type 15 at block `+4`. Its receiver loads the callback from `+8` and executes it at `0x0c1521a4` before returning the block. This is a different mailbox and message layout from the four-slot audio dispatch.

The report callback requires per-device state `+0x98 = 0x0f` on its eligible path. At `0x0c14a7a8` it reads the **absolute** value from `+0x69` and passes it to `0x0c1672c4` at `0x0c14a7b0`. A return other than 1 changes `+0x98` to `0x0d`. This follows the regular request to the Bluetooth worker only; it does not report any observed frame or phone UI change.

## Reproduce

Run `python3 analysis/verify_runtime_dispatch.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_runtime_dispatch.py) checks descriptors, slot registration, direct and indirect dispatch sites, report wiring, and both conversion formulas without executing the firmware.

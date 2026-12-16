# Audio trigger: countdown and exact completion masks

[Русский](xip-audio-trigger-timer.ru.md) · [Firmware map](firmware-map.md) · [Playback timer records](xip-playback-timer-records.md)

In stock **1.1.0.90** the local trigger timer starts with a request for **2,000 or 2,450 ticks**. Completion depends on a separate progress word. One branch requires exactly **1**, the other exactly **30**. The optional callback receives the **last contribution**, not the accumulated word. These are control-flow conditions, not measurements of audible startup delay.

## Setup and start

At `0x0c1aa5fc` the setup code calls `0x0c103a40`. It reuses a nonzero timer handle at `0x2010164c`; otherwise it clears the enabled byte and progress word, passes the record for `APP_BT_STREAM_TRIGGER_TIMEOUT` to `0x0c1accd8` and stores the result. The record's first word is the odd expiry entry `0x0c103979`. The next call at `0x0c1aa602` installs a **different** pointer, `0x0c1a8521`, in the completion slot at `0x20101648` through the setter at `0x0c103a30`. Neither installation proves that a live timer fired.

Both `0x0c1a8b08` and `0x0c1a9700` call the start routine at `0x0c103a74`. It sets the byte at `0x20101642` to one and clears the word at `0x20101644` **before** calling the timer API. The getter at `0x0c101c14` reads `0x20100240`. Zero selects 2,000 ticks, any other byte selects 2,450. Both paths pass that value to `0x0c1ad398` and return zero without propagating its result.

## Completion is not a subset test

The progress function at `0x0c1039c0` first tests the enabled byte. If disabled, it returns zero without accumulating anything. Otherwise it ORs the incoming word into progress. The predicate at `0x0c1aa594` reads the [same flags halfword](xip-playback-timer-records.md) at `0x2013bf96` on each call. The first successful flag test chooses which **exact equality** is required. A failed equality on the first branch does not fall back to the second branch.

| Flags tested in order | Required progress | Local call before the common path |
| --- | ---: | --- |
| Bit 3 set, regardless of bit 0 | `0x01` | `0x0c103848(0)` |
| Bit 3 clear, bit 0 set | `0x1e` | `0x0c1a90e8` |
| Neither set | None | No completion |

Four direct calls at `0x0c1a786e`, `0x0c1a7958`, `0x0c1a7ee2` and `0x0c1a9982` contribute 2, 16, 8 and 4 respectively. These four sum to 30 because they set distinct bits. An OR with 1 would give 31, which does **not** satisfy the second equality. This list is not a census of indirect sources.

At `0x0c1039f0` the code moves the saved incoming word to the first argument register and calls the completion pointer if present. It then calls `0x0c12be6c`, clears the enabled byte and progress word and calls `0x0c1ad3bc` to stop the timer. The caller receives zero both on completion and while waiting. The argument at the call boundary does not show whether its recipient uses it.

## Expiry takes a separate path

The expiry entry at `0x0c103978` calls `0x0c103848(0)`, which clears the separate byte at `0x20100381`, and passes slot 23 and level zero to the [clock request routine](xip-boot-clock-request.md) at `0x0c0fee38`. It then tests the same flags in the same order. With bit 3 set it calls `0x0c131134(7, 0)` and transfers to `0x0c1aa63c(4)`. Otherwise, if bit 0 is set, it transfers to `0x0c0ff6c0(1, 3, 0, 0)`. With neither set it returns. There is no direct store to the progress word or enabled byte in this entry; downstream effects are not inferred.

## Checked file spans

The half-open ranges below are offsets in the unpacked image. The flags pointer was already counted in the playback timer report.

| Range | Use |
| --- | --- |
| `[0x0e9c1c,0x0e9c20)` | Period selector |
| `[0x0eb878,0x0eb87c)` | Separate context base |
| `[0x0eba20,0x0eba30)` | Enabled, progress, callback and timer slots |
| `[0x0eba3c,0x0eba40)` | Callback setter |
| `[0x0eba64,0x0eba74)` | Constructor slots and record |
| `[0x0ebaac,0x0ebab8)` | Start slots |
| `[0x192614,0x192618)` | Completion callback pointer |
| `[0x1a1ba0,0x1a1bbe)` | Timer name including terminator |
| `[0x2065c0,0x2065d4)` | Five-word timer record |

## Reproduce

Run the [checker](../analysis/verify_xip_audio_trigger_timer.py) against the unpacked image. Its local model assumes stable flags, no concurrent writers and normal returns. It checks 32 possible five-bit words under four flag combinations. Across all 24 permutations of the four distinct contributions, each one reaches the optional call as the last argument six times. The model also checks repeated contributions and a missing callback. It does not execute the firmware.

```sh
python analysis/verify_xip_audio_trigger_timer.py unpacked.bin
```

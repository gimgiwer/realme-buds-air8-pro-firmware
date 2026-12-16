# Two A2DP timers with the same period but different state

English | [Русский](xip-a2dp-two-timer-state.ru.md) · [Latency factor](a2dp-latency-factor.md) · [Playback difference history](xip-playback-difference-history.md) · [RTX tick rate](rtos-threads.md)

Stock 1.1.0.90 has two adjacent audio timer records. Both start paths request **10,000 ticks**, nominally ten seconds, but one resets a two-word counter and the other restores a playback factor. Neither the name of the counter nor its period establishes measured bitrate, transport capacity or a listening mode.

| Timer name | File record | Callback entry | Handle slot |
|---|---|---|---|
| APP_POST_CHOPPING_TIMER | `0x206598` | `0x0c10276c` | `0x20100404` |
| A2DP_AUDIO_THROUGHPUT_CHECKER | `0x2065ac` | `0x0c1010b0` | `0x20100400` |

The record order is opposite the order of the handle slots. Each record is 20 bytes: an odd Thumb callback word, a name pointer and three zeros. Both constructor sites call `0x0c1accd8` with a zero second argument. That wrapper extracts the callback and advances the record pointer by four bytes.

See also: [Audio startup: trigger countdown and exact masks](xip-audio-trigger-timer.md).

## Counter: start, renewal and stop

The path at `0x0c101f38` retrieves or creates its handle, clears the eight bytes at `0x20100248` through a single D-register store and calls the timer-start wrapper. The arithmetic at `0x0c10192e..0x0c10193a` shows why this is a counter, not a floating-point measurement: the low word receives an integer addition and its carry feeds the high word. This check is intentionally local to the addition; it does not identify a unit for the increment.

On expiry, the short callback clears the same eight bytes and asks for another 10,000 ticks. It does **not** read the previous value or divide it by elapsed time. The stop path at `0x0c101e72` first stops the timer and then clears both words. All three source constants are eight zero bytes. The counter ends immediately before the marker at `0x20100250`; its reset does not clear that marker.

## Playback holdoff: separate marker and restore

The other start path at `0x0c102bcc` sets the marker to 1, changes the state byte at `0x200cc39e` to 2 if necessary and requests 10,000 ticks. The callback at `0x0c10276c` copies the halfword from audio context `0x201002d8` offset +28 to +26, writes binary32 unity to `0x200cc398` and clears the marker **before** the next condition.

A zero result from `0x0c1b5b30` ends the callback there. Otherwise changing the state byte to 3 and clearing a nonzero byte at `0x200cc39d` independently call `0x0c1025d0`. Thus the callback can invoke that routine zero, one or two times before the final branch to `0x0c10262c`. Unlike the counter callback, it does not directly request another 10,000 ticks. This describes the local calls, not the behavior of downstream routines.

## Checked file spans

Two 20-byte records, names of 24 and 30 bytes including their terminators, and five literal ranges totaling 84 bytes account for **178 new data bytes**. The previously documented holdoff pool at `[0x0eac0c,0x0eac20)` is not counted again. The two callback words supply separate roots for the instruction walk.

**Reproduce:** `python3 -B analysis/verify_xip_a2dp_two_timer_state.py unpacked.bin`. The checker reads the pinned image and exercises carry and eight local restore combinations on the host. It does not execute the firmware.

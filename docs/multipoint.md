# Multipoint: voice, music and the timing window

English | [Русский](multipoint.ru.md) · [Firmware analysis](firmware-analysis.md) · [Key dispatch](key-dispatch.md) · [A2DP latency factor](a2dp-latency-factor.md)

The `1.1.0.90` firmware has separate decisions for **support**, **switching streams** and **adjusting playback timing**. A support callback returns true. The music-switch wrapper requires two or more streaming records and no active voice route. A separate 1,500-tick timer changes a timing calculation; it is not a command to switch phones after 1.5 seconds. The initialization path found here actually sets a configuration byte to **3**, whereas the timer path requires **2**.

Offsets below are in the unpacked file unless marked VA or Thumb pointer. For this XIP code, instruction VA = offset + `0x0c018000`. The words “voice” and “music” refer to the SCO and A2DP paths identified by their diagnostic names. Neither live connections nor audible handovers were measured.

## Support and device state

The [Bluetooth thread](rtos-threads.md) calls the table initializer at `0x13a548`. A load at `0x12b212` supplies Thumb pointer `0x0c0acd85`; `0x12b220` stores it in slot `+0x1c` of the table at VA `0x2011d11c`. The tail call at `0x12b29a` installs the table at VA `0x2012c220`. The query named `bt_callback_is_support_multipoint_ibrt` at `0x13fb00` follows that slot. Its target at `0x094d84` is `movs r0, #1; bx lr`. If either pointer is missing, the query logs a diagnostic and returns zero.

The function named `app_bt_get_device` at `0x136750` accepts indices 0–2 and returns `0x2011e054 + 0x170 × index`. Three internal slots are not proof that three phones can play concurrently. Two shared selector bytes follow the array, each using `0xff` for no selection.

| Quantity | Code | Exact observation |
| --- | --- | --- |
| Active SCO ID, S | `0x188284` | Read VA `0x2011e4a6` (array base + `0x452`). |
| Active A2DP ID, M | `0x18822c` | Read VA `0x2011e4a7` (array base + `0x453`). |
| SCO count, V | `0x188260` | Count slots with byte `+0xea == 1`. |
| A2DP count, A | `0x1881dc` | Count slots with byte `+0x4d != 0`. |

## Which request is made?

- **Music.** `app_ibrt_if_switch_streaming_a2dp` starts at `0x107830`. Its three tests at `0x107856..0x107865` require `S == 0xff && V == 0 && A > 1`. If they pass, it posts callback `0x0c0f21b5` with two zero arguments. The callback enters `0x0da068`. In one local branch (`0x0da096 → 0x18a918`), M must be valid; the loop skips M, requires `+0x4d != 0` and `+0x52 == 0`, and retains the **last** matching slot. There are further policy checks. A successful post is not evidence that the route changed.
- **Voice.** `app_ibrt_if_switch_streaming_sco` starts at `0x1077bc` (VA `0x0c11f7bc`); the previously quoted `0x0c11f7c0` is its first call. If S is absent, the helper at `0x18842c` tries a fallback using nonzero `+0xe9` slots. Without an ID the wrapper returns. Otherwise it queues `0x0c11f679` with the selected ID and zero only if `V > 1` **or** the alternative lookup at `0x1882fc` returns something other than `0xff`. That lookup first considers other `+0xe9` slots, then checks a second candidate using `+0xe8` and a further predicate in one state.
- **Local key path.** The UI callback at `0x0db104` can route to `0x0da1fc`. For event 6 the first byte of the jump table at `0x0da214` is 10, selecting `0x0da228`. A nonzero result from the check at `0x13746c` reaches the selector at `0x0da1bc`. With S present it considers the voice route, not music. With S absent, V zero and A above one it enters `0x0da068` **directly**, bypassing the music wrapper's queue. This is a path through one registered key profile, not a physical gesture assignment.

**Queue evidence.** Both wrappers tail-call `0x13a280`. The pool descriptor at `0x209f18` specifies 120 blocks of 28 bytes. The producer writes type 15 at `+4`, callback at `+8`, arguments at `+0x0c/+0x10` and two zeros at `+0x14/+0x18`. The consumer at `0x13a12c` checks the type, loads those four arguments and executes `blx r5` at `0x13a1a4`. Both sides use the handle at VA `0x2011e768`.

## What the timer changes

1. **Configuration.** The chain `0x0db098 → 0x107658 → 0x0fc69c` prepares a configuration. At `0x0fc6c2..0x0fc6cb` the code writes 3 to its second byte. The setter at `0x10818c`, called from `0x0fc71c`, stores `min(byte, 3)` at VA `0x20104855`. The timer path reads the same byte via `0x107958` and requires **2** at `0x19132a`. No later change to 2 was established by this trace.
2. **Link filter.** If the first test passes, `0x191806` calls through `0x151258` to `0x1623a0`. This walks the list headed at VA `0x2012fd98`, counting entries whose byte at `+0x3c` is 2, 3, 4 or 7 and whose byte at `+0x44` is not `0x0f`. The count must exceed one. It is not the A2DP streaming count above.
3. **Window.** The descriptor at `0x20bd30` names `APP_MULTIPOINT_TIMER`. The code reuses a handle or requests a one-shot timer, sets the flag at VA `0x2013bf98` to 1 and requests **1,500 ticks** at `0x191820`. The [1 kHz RTX configuration](rtos-threads.md) gives a nominal 1.5 seconds. The flag is set before the start result is known. The expiry callback at `0x18f85c` only clears it.
4. **Consumer.** The timing helper at `0x0eca98` (VA `0x0c104a98`) reads the flag via `0x191d48`. On paths that pass the device and audio checks, it computes a base value from the selected device fields below. A set flag adds **100,000** at `0x0ecb02`. A comparison with 500,000 does **not** clamp this result: the extra call at `0x0ecb14` rereads the flag without modifying the float. The code converts the result to an unsigned integer and calls `0x0ec840`.

| Selector at `+0x53` | Codec field at `+0x41` | Base value before the flag adjustment |
| --- | --- | ---: |
| `0xff` | 1 or 2 | 220,000 |
| `0xff` | other | 0 |
| 2 | any | 23,000 × N + 115,000 × F |
| other | any | 240,000 |

N is the helper's second argument; F is the [stored latency factor](a2dp-latency-factor.md) at VA `0x200cc398`. The selector-2 branch uses a binary32 fused multiply-add. For example, N = 1 and F = 1 give 138,000 without the flag or 238,000 with it. The downstream function subtracts half a buffer duration before scaling by 2/625. The duration helper at `0x1904a4` uses samples × 1,000,000 / sample rate. This supports a **microsecond** interpretation of the timing values, hence an adjustment of about **100 ms**, not a measurement of end-to-end delay.

## Extended focus handlers

At `0x114988` the code passes a count of **7** and VA `0x2c21fce8` (file `0x207ce8`) to the registration function. The earlier address `0x2c21fcf4` points to the second 12-byte record. Names alone overstate what the final two callbacks do.

| ID | Stored name | Handler offset | Observed behavior |
| --- | --- | ---: | --- |
| `0xe101` | `A2DP_PLAYING_DEVICE` | `0x114824` | Resolves a device and forwards to `0x18888c` if found. |
| `0xe102` | `APP_TWS_CMD_MOBILE_PLAYBACK_INFO` | `0x1148a8` | Forwards to `0x114eac`. |
| `0xe103` | `APP_TWS_CMD_SET_TRIGGER_TIME` | `0x114894` | Forwards to `0x10d6a4`. |
| `0xe104` | `APP_TWS_CMD_SET_ACTIVE_DEVICE` | `0x114840` | Requires a resolved ID. Accepts it if both S and M are absent or if the ID matches S or M. The setter at `0x186c28` stores the state and ID at VA `0x20132eb4/+1`. |
| `0xe105` | `SYNC_FOCUS_INFO` | `0x114810` | Selects `0x18ae18` or `0x18af54` according to its first argument. |
| `0xe106` | `SYNC_SWITCH_INFO` | `0x1147f8` | Only a diagnostic tail call to `0x12b5a8` is visible here. |
| `0xe107` | `APP_TWS_CMD_SYNC_AUDIO_LIST_INFO` | `0x1147f4` | Immediate return (`bx lr`). |

## Reproduce

Run `python3 analysis/verify_multipoint.py unpacked.bin` with Capstone 5. The [verifier](../analysis/verify_multipoint.py) checks the image digest, selected instruction sequences, calls, literals, timer constants and all seven table entries. It does not execute firmware, establish the final configuration of a particular unit or test two phones.

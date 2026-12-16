# Prompt requests: queue, timers and language selector

English | [Русский](prompt-queue.ru.md) · [Embedded audio](prompt-assets.md) · [Power prompts](power-prompts.md) · [Thread map](rtos-threads.md)

In **1.1.0.90** a sound ID, a queue request type and a thread signal are three separate values. Identical queued requests are normally coalesced, but sound IDs **0x45 and 0x46** are exceptions. A debug name is not proof of an audible prompt. Addresses are Thumb XIP addresses unless stated otherwise.

See also: [Playback timing flag and prompt protection timer](xip-playback-timer-records.md).

## Which requests survive

The call at `0x0c0ffac6` reaches setup `0x0c1ac104`. It creates a pool from the first two words of `0x2c24c954` (8 blocks of 12 bytes), initializes a linked list and starts `app_prompt_handler` at `0x0c1ac1c0`. The pool handle is at `0x2013c580`, the list handle at `0x2013c4f8`. Eight is the configured pool size, not a measured queue depth. Each request is copied as three words.

| Byte offset | Meaning on the inspected paths |
| --- | --- |
| `+0` | Request type. |
| `+1` | Routing flag. For type 0 it selects whether the sound word is ORed with `0xe000` or `0xf000` before the media call. |
| `+2` | Byte from the caller, also used as the second argument on deferred dispatch. |
| `+4` | Sound ID, a full word. |
| `+8` | Callback pointer for type 9; not a proven callback for other types. |

The insertion logic at `0x0c1aa8d8` can put a request at either end. After special-case handling, the prepend path is selected when byte `0x2013c584` is set, or when byte `0x2013c4f4` is set and the routing flag is zero. Otherwise the ordinary path calls the append helper at `0x0c1aa6c8`. Separate callers can enter that helper directly.

Both paths call `list_find` with predicate `0x0c1aa650`. In order it matches byte +2, word +4 and byte +0. The routing flag and callback are **not** compared. After a match, unsigned `(sound − 0x45) <= 1` makes the predicate return false. Thus the same type, argument and sound can be queued again for the two exceptions. For other IDs a duplicate skips allocation but can still signal the worker. This says nothing about repetitions after removal or whether playback succeeds.

## The thread and its timers

The worker requires event status 8 and checks signal masks in order **1, 2, 4**, not three independent actions per return. Mask 1 can call dispatcher `0x0c1aae08` when the busy byte is clear. Mask 2 enters a list-clearing path. Mask 4 clears the busy byte, resets the current ID and can resume dispatch.

On the ordinary head path, type 9 is special. The worker takes the sound and callback at `0x0c1aaeee`, removes the request at `0x0c1aaf08`, then branches to the callback at `0x0c1aaf1a`. One producer stores the Thumb pointer for `0x0c1ab140`, allowing the sound request to be evaluated again. The separate 12-entry halfword table at `0x0c1aaeaa` sends slot 9 to a diagnostic, not to that callback. This is not a strict FIFO: a separate scan can also select the last record after finding a non-9 type.

| Path | Timer | Start argument |
| --- | --- | ---: |
| Ordinary dispatch before the type table | `app_prompt_protector_timer` | 15,000 |
| Type 10 | `app_prompt_wait_master_sync_play_req_timer` | 3,000 |
| Type 11 | `app_prompt_wait_slave_play_req_timer` | 3,000 |

Both wait callbacks signal mask 4. The protector can rearm for sound `0x1f` when its additional check succeeds; otherwise it signals mask 2. These are timer arguments, not measured durations or playback limits.

## Why the language label is insufficient

The selector word at `0x2013c4d0` has a setter at `0x0c1abbbc` and a getter at `0x0c1abbc8`. Three setup paths pass a sign-extended byte from record offset +4. The handler at `0x0c0fb500` reads the word, passes the **same value** back to the setter, stores its low byte at record offset +4 and requests sound 2, labeled `[LANGUAGE_SWITCH]`. No toggle is visible in that handler.

For this request, the ordinary gate at `0x0c1aaa1c` returns zero for IDs up to `0x24` except the separately handled `0x15`. Independently, even if the asset switch is reached, the ID 2 branch at `0x0c1ab930` selects pointer `0x2c2333a8` with **length zero** when the selector is zero. A nonzero selector leads to the same `media map invalide` diagnostic seen on the separate ID `0x16` catalogue path. These paths do not identify a default spoken language or prove a working locale switch.

Run `python3 analysis/verify_prompt_queue.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_prompt_queue.py) checks the hash, descriptors, insertion and dispatch branches, timer arguments and map-selector references without running firmware or playing audio.

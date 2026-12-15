# Gesture settings and media actions (1.1.0.90)

English | [Русский](gesture-settings.ru.md) · [Capacitive sensing](capsensor.md) · [Key dispatch](key-dispatch.md) · [Firmware analysis](firmware-analysis.md)

The [call-gesture follow-up](call-gestures.md) traces the call-context paths separately from the media defaults.

A double tap can select **play/pause or a different handler**. The settings record, the sensor event and the action are three separate numbers. In the default profile, gesture **2** maps to sensor event **9** and action **1**. The profile updates context 0. Context 2 still has its own entry for event 9.

This is the capacitive path, not a reconstruction from the generic key timer. All addresses below are virtual unless marked as unpacked file offsets. Callback pointers include the Thumb bit. The image shows defaults, not the current preferences of a paired device.

## What the sensor counts

- The thread initializes a scale of 25 at `0x0c10b76e` and a floating-point threshold of 17 at `0x0c10b774`. The classifier configuration at `0x2c21f4d0` contains signed words −5000 and −3500, the channel indices 6, 3, 2 and halfwords 450, 20, 400, 400, 400, 400, 1600, 5000 and 20000 starting at +`0x0c`.
- At `0x0c10dbd8` one release path selects code 8 when the scaled interval is **above 20 and below 450** for a fresh sequence. For a stored candidate above 7 the lower limit is zero. The halfword jump table at `0x0c10d3c2` advances the stored code on repeated 8s: **0 → 8 → 9 → 10 → 11 → 12**. See `0x0c10d968`, `0x0c10dab2`, `0x0c10dabc`, `0x0c10daa8` and `0x0c10d99e`. A separate finalizer at `0x0c10b910` compares the selected channel's scaled counter difference with 400 before returning a code and clearing the counters.
- The held-input path at `0x0c10d726` tests the scaled difference against 1600 and can select code 6 at `0x0c10d75a`. The next state compares against **5000 − 1600**, not another 5000 (`0x0c10d620..0x0c10d648`). At the initial scale these differences correspond to 64 and 136 increments. They are not measured wall-clock times. Candidate 7 does not pass the [gesture filter](capsensor.md).
- For a directional gesture, `0x0c10d260` compares the span of two tracked values with the threshold 17. On the qualifying branch, the signed comparison at `0x0c10d2b2` selects 21 if the index at `0x201029f8` precedes the one at `0x20102aac`, otherwise 22. The flag at `0x201029f4` must be clear for the immediate return. Physical swipe orientation is not established by these indices.

## Stored profile and live callback tables

The startup call at `0x0c0fd5dc` passes zero to `0x0c0832f0`. After the data-manager readiness check, `0x0c07e570` copies **41 bytes** from `0x200cefb9`: one count byte and room for ten four-byte records. A nonzero count selects the saved profile unless the caller requests a reset, as at `0x0c0787a8`. Otherwise the initializer sets count 10, copies 40 bytes from `0x2c1d83c0` and applies the defaults. The five rows below appear first for selector 2, then for selector 1. Each record is **[selector, qualifier, gesture, action]**, with qualifier 1 in the defaults.

| Gesture | Sensor event | Default action | Interpretation in context 0 |
| ---: | ---: | ---: | --- |
| 1 | 8 | 0 | Single tap: null callback |
| 2 | 9 | 1 | Double tap: play/pause |
| 3 | 10 | 6 | Triple tap: forward when eligible, otherwise play |
| 4 | 6 | 8 | Hold: gated mode cycle |
| 6 | 13 | 0 | Null callback; the sensor filter does not emit 13 |

The applicator at `0x0c083254` uses the six bytes **[8, 9, 10, 6, 0, 13]** at `0x2c1d83b8`. Gesture 5 maps to zero, not event 11. The 32-entry action table at `0x2c1d83e8` contains 20 non-null pointers. Actions 9, 10, 13 and 16 point to immediate `bx lr` returns. A non-null pointer is not proof of an implemented action.

Two representations coexist:

- **Saved records.** The merge path at `0x0c07e4c8` uses `0x0c0832c8` to match selector, qualifier and gesture. Incoming selector 4 matches either selector. The merge replaces only the action byte. The full-copy path at `0x0c07e524` instead replaces all 41 bytes.
- **Live tables.** The applicator ignores the qualifier, uses context 0 and passes selector minus one to `0x0c083148`. Selectors 1 and 2 update their respective tables; selector 4 updates both. Each table contains 16 eight-byte records: event and context at +0/+1, Thumb callback at +4. The table descriptors are at `0x2c1d8468`. Initial tables at `0x200c81d0` and `0x200c8250` are identical (file offsets `0x23e154` and `0x23e1d4`).

## Resolving an event

The local event-15 handler at `0x0c080158` inverts the saved GPIO `0x18` bit (`0x0c07f744`, `0x200d21d6`). The helper at `0x0c08324c` maps input 1 to table 0 and other inputs to table 1. Together these select table 0 for a low GPIO and table 1 for a high GPIO. This does not assign physical left and right.

At `0x0c08298e`, status from `0x0c0f9c98` selects context **0 for 0, 6 or 26**, otherwise **2** (mask `0x04000041`). The lookup at `0x0c0831f8` returns the first matching pointer. Events 7 and 13 ignore context; there is no 7 row and the first 13 row wins. The local path can call the result at `0x0c0828b2` after further checks. These are the initial values on both sides:

| Event | Context 0 | Context 2 |
| ---: | --- | --- |
| 8 | null | null |
| 9 | `0x0c082e6d` | `0x0c0841fd` |
| 10 | `0x0c082da5` | `0x0c084241` |
| 11 | `0x0c0830ed` | `0x0c0830ed` |
| 6 | `0x0c082d7d` | `0x0c0841a1` |
| 13 | null | null |
| 21 | `0x0c082d65` | `0x0c082d65` |
| 22 | `0x0c082d4d` | `0x0c082d4d` |

## Evidence for the action names

- **Media.** With the status gates clear, action 1 chooses AVRCP panel key `0x44` (play) if the selected device's byte at +`0x50` is zero, otherwise `0x46` (pause). Action 6 chooses `0x4b` (forward) only when `0x0c077e04` returns nonzero and the same byte is set; otherwise it chooses `0x44`. Action 5 follows the analogous path with `0x4c` (backward). Follow `0x0c0f9ffc` to `0x0c0f9e90`: the switch at `0x0c0f9ec8` issues paired calls with flags 1 and 0 to `0x0c1673dc`, whose diagnostic names `btif_avrcp_set_panel_key`. The pause branch clears the byte; play and forward set it. No phone response was observed.
- **Hold.** Action 8 conditionally reaches `0x0c074cb4`. Its mode-selection paths at `0x0c074b6c` and `0x0c074c24` consult four (mode, enabled) pairs at `0x200c8188`. The initial pairs are (0,0), (8,1), (13,0), (1,1). This does not establish a fixed sequence of named ANC modes.
- **Volume.** Events 21 and 22 are outside the six-gesture settings map. Their default callbacks reach `0x0c14e2ac` and `0x0c14e2b8`, selecting operations 1 and 2 of `0x0c1a7154`. The worker at `0x0c1a6fe0` routes these to level **increase** (`0x0c1aa1fe`) and **decrease** (`0x0c1aa464`). These are sensor event numbers, not the UI wear-event keys.

## Reproduce

Run `python3 analysis/verify_gesture_settings.py unpacked.bin`. The [verifier](../analysis/verify_gesture_settings.py) reads the tables and checks the instruction sites and derived mappings. It does not execute the image.

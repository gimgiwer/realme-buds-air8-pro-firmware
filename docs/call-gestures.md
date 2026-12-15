# Call gestures and the three-slot classifier (1.1.0.90)

English | [Русский](call-gestures.ru.md) · [Gesture settings](gesture-settings.md) · [Multipoint](multipoint.md)

**A double tap requests an answer for an incoming call and a hang-up for an established call. A hold rejects that incoming call, but can fall back to the configured media hold once the call is established.** Those are the simple one-phone paths, assuming the event passes the guards below. A waiting call can change all three gestures, including the triple tap.

The [realme RMA2507 guide, p. 5](https://image01.realme.net/general/20260611/17811457018956cf8fd95f6d7469593efcf618f1a2375.pdf#page=5) describes double-tap answer/end, a two-second hold on either side to decline, and triple tap for the next track during playback. These are intended controls. The binary independently connects sensor events to call requests. The [scaled hold threshold of 1600](gesture-settings.md) is not a measurement of how long a user must press. No call was placed or timed.

## Single-phone cases

Use `setup,call,held,audio` order, **one digit per field**. Where two codes share a row, only the audio-link state differs. These examples assume a consistent selection of the same primary phone, with the other two slots at `0000`. Numbers in the status and class columns belong to **different decisions**.

| Primary | Status | Class | Double (9) | Hold (6) | Triple (10) |
| --- | ---: | ---: | --- | --- | --- |
| `1001` / `1000` incoming | 7 | 1 / 2 | Answer | Hang up (decline) | Return |
| `0101` / `0100` established | 9 | 3 / 7 | Hang up | Profile | Return |
| `1101` call plus incoming | 10 | 5 | Call hold (1) | Call hold (0) | Call hold (2) |
| `0111` call plus held | 11 | 6 | Hang up | Profile | Call hold (2) |
| `3001` / `3000` setup 3 | 8 | 4 / 43 | Hang up | Profile | Return |
| `2001` setup 2 | 8 | 44 | Return | Profile | Return |
| `0001` audio only | 20 | 44 | Return | Profile | Return |

**Why the two setup values differ:** at `0x0c083a12`, setup 2 requires audio 1, **B.setup = 2 and C.setup = 1**, plus zeroes in the remaining fields, to reach class 41. With the other slots idle it reaches 44 instead. The coarse status 8 alone cannot predict a hang-up. With all three slots `0000` the status is 6, so the normal lookup selects context 0 rather than the call table.

## Two decisions before the action

Addresses are virtual except for the two unpacked file offsets. Thumb pointers include bit 0.

1. **Context.** `0x0c08298e` calls `0x0c0f9c98`. Mask `0x04000041` at the load site `0x0c0829d2` selects context 0 for status 0, 6 or 26; the rest select 2. This status routine reads the device chosen by `0x0c1a0a60`, which checks setup first, and a second index from `0x0c1a0b24` (1 if the first is 0, otherwise 0). Status results 7, 8, 9, 10 and 11 appear at `0x0c0f9d30`, `0x0c0f9d6c`, `0x0c0f9de6`, `0x0c0f9dea` and `0x0c0f9e58`.
2. **Callback guard.** Both initial tables (file `0x23e154`, `0x23e1d4`) contain the context-2 pointers below. For an index 0–2, `0x0c078acc` reads a byte at `0x200ce6dc + index`. A nonzero value suppresses the double and triple callbacks. The hold wrapper then allows only the profile fallback for status 9 and a valid event-6 record. No user-facing name is assumed for this byte. Normally the wrappers recheck the event at record +1.
3. **Class.** Each handler calls `0x0c0837f8`. It prefers the active SCO slot from `0x0c1a0284`, then tries `0x0c1a0a60`. The other slots are ordered by `0x0c083644`, which considers nonzero setup/call or audio 1 and can consult `0x200d2edd` when breaking a tie. The stores at `0x0c083824` return **A, B, C**. These are ordered slot IDs, not fixed phones, left/right ears or evidence that three phones can connect simultaneously.

| Event | Initial pointer | Handler | TBB instruction | Class range | Outside range |
| --- | --- | --- | --- | --- | --- |
| 9 double | `0x0c0841fd` | `0x0c084090` | `0x0c0840a0` | 1–43 | Return |
| 6 hold | `0x0c0841a1` | `0x0c083f74` | `0x0c083f86` | 1–35 | Profile |
| 10 triple | `0x0c084241` | `0x0c084000` | `0x0c084010` | 5–32 | Return |

At `0x0c14ea7a` the diagnostic `(conn call setup held audio)=` labels the fields loaded at `0x0c14ea9c`. In each `0x170`-byte record at `0x2011e054 + 0x170 × index` these are `+0x10f, +0xe9, +0xe8, +0xeb, +0xea`. The classifier reads only the last four, in the matrix order **setup, call, held, audio**. At `0x0c083836` the A fields go into `r8, r9, r10, r4`. B and C use `r11, [sp+4], [sp+8], r5` and `[sp+20], [sp+16], [sp+12], r6` respectively. The branch tree compares individual bytes and checks groups for zero by OR. No connection flag is part of the 12-digit class key.

## Reading the action codes

These are shorthand for **requests in program order**, not guaranteed phone responses. `-` returns, `+` means “then”.

- **F**: at `0x0c083fc2` a valid hold passes the side byte to `0x0c082538`. Its high byte is now zero, so `0x0c082566` looks up **event 6, context 0**, then calls a non-null result at `0x0c082570`. This is profile-dependent, not a hardwired ANC command.
- **G**: `0x0c0fa0ac` chooses a device again; it need not be A. Its TBB at `0x0c0fa0e0` maps G8 to `btif_hf_answer_call` (`0x0c16a9b0`), G9 to `btif_hf_hang_up_call` (`0x0c16a9d4`), G15/G16/G17 to `btif_hf_call_hold` (`0x0c16aad0`) with `r1 = 2/1/0` respectively and `r2 = 0`. G22 disconnects the audio link (`0x0c16aa1c`) and sets a marker at device-array base `+0x47e`. That is not itself a hang-up.
- **P**: the last letter identifies the requested slot. Wrappers `0x0c11f730`, `0x0c11f74c`, `0x0c11f768` and `0x0c11f784` queue operations 7, 8, 10, 11 respectively via `0x0c1522ec` (message 15, callback `0x0c0f25fd`). On the local path `0x0c0f266a` calls `0x0c0f2300`. Its TBH at `0x0c0f232a` routes P7 to create audio (`0x0c16aa58`) if audio ≠ 1, P8 to disconnect audio if audio = 1, P10 to answer and P11 to hang up if connected. **P8 and G8 are different operations.**
- **AB** = P8A + P7B. **AC\*** = P8A + P7C, then store B at `0x200d2edd`. **AB?** = P10B + P11A only if A ≠ B. **AC?** = P10C + P11A only if A ≠ C. In class 13 the code really loads C (`0x0c083fe2`) even though C's four fields are zero. Eligibility is checked separately.
- **B\***: if A ≠ B, request P11A and call `0x0c11f70c` on B; request P7B either way. **R16 / R15**: if the unsigned result of `0x0c077fd0` is ≤1, request G16 / G15 respectively, otherwise G15 / G16. The opposite branches are at `0x0c084124` and `0x0c084036`.

## Complete static decision matrix

The classifier has 43 non-default matches: idle 0 and **42 nonzero classes**, with no match for 26. The gesture jump tables still have an index 26. Class 44 is the other-input fallback (`0x0c0838ac` and conditional writes of 44). The matrix shows what the handlers would do **if reached**, even for idle or unproduced rows. It is not a list of reachable retail modes.

| Class | A | B | C | Double | Hold | Triple |
| ---: | --- | --- | --- | --- | --- | --- |
| 0 | `0000` | `0000` | `0000` | `-` | `F` | `-` |
| 1 | `1001` | `0000` | `0000` | `G8` | `G9` | `-` |
| 2 | `1000` | `0000` | `0000` | `G8` | `G9` | `-` |
| 3 | `0101` | `0000` | `0000` | `G9` | `F` | `-` |
| 4 | `3001` | `0000` | `0000` | `G9` | `F` | `-` |
| 5 | `1101` | `0000` | `0000` | `G16` | `G17` | `G15` |
| 6 | `0111` | `0000` | `0000` | `G9` | `F` | `G15` |
| 7 | `0100` | `0000` | `0000` | `G9` | `F` | `-` |
| 8 | `0101` | `0100` | `0000` | `G9` | `F` | `G22` |
| 9 | `1000` | `0100` | `0000` | `P10A+P11B+P7A` | `F` | `-` |
| 10 | `0101` | `1000` | `0000` | `AB?` | `P11B` | `P10B+AB` |
| 11 | `3001` | `0100` | `0000` | `AB?` | `F` | `-` |
| 12 | `1001` | `1000` | `0000` | `G8` | `G9` | `-` |
| 13 | `1000` | `1000` | `0000` | `-` | `AC?` | `-` |
| 14 | `3001` | `1000` | `0000` | `AB?` | `F` | `-` |
| 15 | `3001` | `3000` | `0000` | `G9` | `F` | `-` |
| 16 | `1101` | `0100` | `0000` | `R16` | `G17` | `R15` |
| 17 | `0111` | `0100` | `0000` | `G9` | `F` | `G15` |
| 18 | `1101` | `1000` | `0000` | `-` | `G17` | `-` |
| 19 | `1001` | `0100` | `0000` | `P10A+P11B` | `F` | `-` |
| 20 | `1001` | `3000` | `0000` | `P10A+P11B` | `F` | `-` |
| 21 | `0101` | `0100` | `0100` | `G9` | `F` | `AC*` |
| 22 | `0101` | `0000` | `0100` | `G9` | `F` | `AB` |
| 23 | `1001` | `1000` | `1000` | `G8` | `G9` | `-` |
| 24 | `0101` | `1000` | `1000` | `P10B+AB+P11A` | `P11C` | `P10B+AB` |
| 25 | `3001` | `1000` | `1000` | `AB?` | `F` | `-` |
| 26 | `----` | `----` | `----` | `-` | `F` | `-` |
| 27 | `3001` | `1000` | `3000` | `G9` | `F` | `-` |
| 28 | `0101` | `1000` | `3000` | `G9` | `F` | `-` |
| 29 | `3001` | `0100` | `1000` | `G9` | `F` | `-` |
| 30 | `1101` | `0100` | `0100` | `G16` | `G17` | `G15` |
| 31 | `1101` | `1000` | `1000` | `-` | `G17` | `-` |
| 32 | `0111` | `0100` | `0100` | `G16` | `F` | `G15` |
| 33 | `3001` | `1000` | `0100` | `G9` | `F` | `-` |
| 34 | `0101` | `3000` | `1000` | `AB?` | `F` | `-` |
| 35 | `0101` | `0100` | `1000` | `B*` | `G9` | `-` |
| 36 | `3001` | `3000` | `1000` | `G9` | `F` | `-` |
| 37 | `0101` | `1000` | `0100` | `P11A` | `F` | `-` |
| 38 | `0101` | `0120` | `1000` | `AB?` | `F` | `-` |
| 39 | `0101` | `1000` | `0120` | `P11A` | `F` | `-` |
| 40 | `1001` | `0100` | `1000` | `P10A+P11B` | `F` | `-` |
| 41 | `2001` | `2000` | `1000` | `G9` | `F` | `-` |
| 42 | `1001` | `3000` | `1000` | `G8+P11B` | `F` | `-` |
| 43 | `3000` | `0000` | `0000` | `G9` | `F` | `-` |
| 44 | `----` | `----` | `----` | `-` | `F` | `-` |

## Reproduce

Run `python3 analysis/verify_call_gestures.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_call_gestures.py) follows field comparisons and OR constraints statically, checks all 12 fields at each non-default leaf, and reads all 106 jump entries (25 distinct destinations). It checks selected slot loads, direct calls, guards and diagnostic labels. It does not execute the image, prove that all slot orders can occur, or test a phone.

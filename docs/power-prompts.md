# Low-battery sound routing (1.1.0.90)

English | [Русский](power-prompts.ru.md) · [Battery reporting](battery-reporting.md) · [Embedded audio](prompt-assets.md)

Two ordinary low-battery paths request sound `0x4a`. Its SBC resource has a nominal duration of **0.784 seconds**; that is derived from the encoded samples, not measured playback. The voltage comparisons below are unsigned and use scaled readings consistent with mV, not hardware measurements.

## Battery and UI request paths

- **Driver:** In `0x0c0fc342`, a valid filtered average strictly below the initial threshold 3100 produces event 4. With driver state 0, the byte jump table at `0x0c0fc542` sends event 4 to `0x0c0fc5a2`, which requests `0x4a` with argument 0 via `0x0c1ab140`. The 1,000-unit delay at `0x0c0fc5c4` schedules `0x0c0fd2b9`, not the same sound request.
- **Gauge:** Registration at `0x0c08146a` maps event `0x17` to `0x0c080518`. If the guard at `0x0c080528` returns zero and both readings are ≤3300, the handler sets the low-level flag at `0x200ce665`. It also requests `0x4a` at `0x0c080566` if `0x0c077ba8` reports local state (`0x200ce663`) equal to 4. The helper at `0x0c076554` has another guarded request for `0x4a`.
- **Separate named timer:** The descriptor `0x2c21de64` names `QC_AMING` and points to `0x0c0fc93d`. The nonzero branch at `0x0c07db06` sets `0x200ce810` to 2 and starts a 2,000-unit timer. Its callback at `0x0c0fc93c` rearms it for another 2,000 units and requests `0x4a`. The opposite branch at `0x0c07db42` clears the state and calls the stop helper `0x0c0fc960`. This timer does not establish a repeat interval for the ordinary low-battery path.
- **Another UI sequence:** At `0x0c08074c`, a nonzero low-level flag leads to an immediate request for `0x46`. A clear flag schedules `0x0c082b35` after 100 units; that callback requests the same sound only if `0x0c0744c4()` and `0x0c077a64()` both return zero. An immediate request does not guarantee immediate playback.

## Resource selection is separate from label lookup

`0x0c143130` returns debug labels for IDs 0–44. In the playback setup, one path is special for ID `0x16`; the normal switch at `0x0c1ab640` uses its own table at `0x0c1ab654`. When word `0x2013c4d0` is zero, the following branches write the data pointer and length at `0x0c1ab716..0x0c1ab720`:

| Request ID | Branch | Address | Size | Catalogue row | Frames / nominal duration |
| --- | --- | --- | ---: | ---: | ---: |
| `0x46` | `0x0c1ab778` | `0x2c238818` | 3,784 bytes | 40 | 86 / 0.688 s |
| `0x4a` | `0x0c1ab8c8` | `0x2c239f9c` | 4,312 bytes | 44 | 98 / 0.784 s |
| `0x55` | `0x0c1ab860` | `0x2c234388` | 10,648 bytes | 55 | 242 / 1.936 s |

Battery-related helpers request `0x55` at `0x0c079c38` and `0x0c079d68`; those calls do not identify the wording. Catalogue row numbers are physical indices, not sound IDs.

The labels `[BT_CHARGE_PLEASE]` (sound ID `0x17`) and `[BT_CHARGE_FINISH]` (sound ID `0x18`) lead to `0x0c1aba3a` and `0x0c1aba2e`. Both branches select `0x2c2316c8` with **zero length**. Catalogue row 47 has 7,392 bytes at that address, but the normal playback branches do not use that length. Neither label proves a playable charge announcement. These sound IDs are not events `0x17` and `0x18` from the separate battery queue.

Run `python3 analysis/verify_power_prompts.py unpacked.bin` to verify these anchors, addresses and SBC frame counts. No firmware or audio was played, and this earbud image does not establish the control logic of the case LED.

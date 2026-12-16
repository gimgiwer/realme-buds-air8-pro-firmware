# Sensor-hub results on the main MCU

[Русский](sensor-results.ru.md)

Scope: unpacked 1.1.0.90, static evidence. This follows the FIR-LMS capture
user (2) from the sensor-side producer across the internal core bridge into
the main MCU consumers. It does not describe Bluetooth packets, prove that a
particular feature is enabled, or establish which events occur on a device.
See [sensor frame processing](sensor-frame-processing.md) for the sensor-side
detectors and the separate, 20-byte internal per-frame control object.

## Three different sizes

Let **E** be the 268-byte result envelope at sensor address `0x2031b7a8`,
and **R** its payload starting at E+12. E+0 is a widened byte read from
`0x2031a36c`, E+4 is the payload length (32-bit), and E+8 is the tag (32-bit).
These lengths and offsets describe this build, not a standalone protocol
definition.

| Item | Where | Confirmed fields in the FIR-LMS path |
|---|---|---|
| Result envelope | E | 268 bytes passed to the sender; meaningful payload size depends on the tag |
| Capture descriptor | U+0x120 | E pointer at +0, 16-bit envelope length at +4, capture flag 0 at +6 |
| MCPP notification | U+0x130 | Type 13 at +0, capture user at +1, endpoint bytes at +2 and +3, descriptor pointer at +4, 16-bit descriptor size 8 at +8 |

Here U = `0x2030bf74` + 0x154 × user. In
`mcpp_capture_ctl_cmd_send_handler_done` (`0x00547b48`), user byte
U+0x150 and endpoint values U+0x14c/U+0x148 supply the notification fields;
U+0xea must be nonzero. The routine forwards **12 notification bytes**
at `0x00547bb0`–`0x00547bb6`. No meaning is assigned to the remaining
descriptor/notification bytes by these stores.

## Sensor-side send and main-MCU dispatch

1. **Produce E.** At `0x004c0696`–`0x004c06ca` the detector result
   path writes E+4=52 and E+8=3, copies 52 bytes into R and calls
   `0x0054a780` with length 268. The mode suggestion at `0x00549e2c`
   instead checks mode 1–13, sets E+4=3/E+8=0 and writes mode, type and
   option at R+0/+1/+2; it calls the same sender at `0x00549e56`.
   A distinct stage path writes tag 2 at `0x004c08cc`.
2. **Make the notification.** The sender `0x0054a780` is named
   `app_voice_assist_fir_lms_cp_send_stl_to_bth` in diagnostics. Its
   immediate path passes user 2 at `0x0054a7f6`–`0x0054a7f8`.
   The deferred CP path stores the pointer/length at `0x2031bc88`/
   `0x2031bc8c` and sets a pending byte at `0x2031bc87`. The path
   at `0x0054a71a`–`0x0054a72c` submits them with user 2 and clears
   that flag. Both reach `0x00547b48`.
3. **Send bridge command 0x18.** Route config `0x203046b4` has bridge
   selector 3 and the no-response command at +4; `0x005479b2` reads
   that halfword and `0x005479b6` tails to `0x00549768`, which
   enqueues via `0x00545e3c`. Sensor record `0x20306c60` and main
   record `0x2c256038` (file `0x23e038`) are both named
   `BTH_SENS_TASK_CMD_MCPP_NO_RSP`. The sensor TX record is
   `0x00547859` (Thumb pointer), reaching `0x00545adc` via
   `0x0054972c` and `0x00545be8`. The bridge adds 4 bytes (command
   at +0, sequence at +2, both 16-bit) before sending on channel 0.
   That is **16 bridge bytes for this result**, not a 268-byte copy.
   The 12-byte body contains a descriptor pointer; the descriptor in
   turn contains an envelope pointer.
4. **Receive on the main MCU.** Callback `0x0c0f4b69` queues the
   bridge data at `0x200e11cc`. The `core_bridge_rx_thread`
   command dispatch at `0x0c0f4706`–`0x0c0f4712` strips the
   4-byte header and calls record+12, `0x0c1100a8` here (Thumb
   pointer `0x0c1100a9`). The 12-byte branch goes through
   `0x0c10ff88` to the fallback callback `0x0c10fa74`, which
   extracts the user, descriptor pointer, and descriptor size when
   type is 13. Initialization at `0x0c11051a` installs the next
   callback, `app_mcpp_result_process` (`0x0c1103f4`).
5. **Deliver E.** `app_mcpp_result_process` requires descriptor size
   8; flag 0 selects `0x20103a20` + 0x70 × user + 0x64. It loads
   the envelope pointer and sign-extends the length halfword before
   calling the slot. Registration at `0x0c0f7832` sets user 2's
   capture slot to `0x0c0f729d` (Thumb pointer); the MCU actually
   starts the consumer at `0x0c0f729c`. This callback dereferences
   E; there is no 268-byte result body in the bridge RX queue.

## What the MCU does with the result

The consumer reads E+8 at `0x0c0f729e`, compares it unsigned against
4, and dispatches through the table at `0x0c0f72a8`.

| Tag | Main-MCU destination | Observed behavior |
|---|---|---|
| 0 | `0x0c0f7320` | Rechecks mode 1–13; indexes pointer table `0x200ce300` by mode and forwards R+1 and R+2 through `0x0c0b0be4` |
| 1 | `0x0c0f72ca` | Returns without action |
| 2 | `0x0c0f72fc` | Stage/state path; conditionally forwards R+0 to `0x0c0f8898` or `0x0c0f88c0` |
| 3 | `0x0c0f72b2` | Detector status; branches below |
| 4 | `0x0c0f72ce` | Separate table-copy path, not identified here with a sensor producer |

Tag 3 has three independent checks, in this order:

- **R+0 or R+4 equals 1 (words):** passes R to `0x0c0757ec` and
  `0x0c075728`. The latter allocates and copies 52 bytes and saves
  the new pointer at `0x200ce584`. Under additional feature gates,
  `0x0c0f7380` calls parameter wrapper `0x0c0f8118` with
  pointers into R at +0x10, +0x18, +4, +0x12 and +0x1c. A
  later path reads the cached **wind** status byte R+0x30 at
  `0x0c07579a` and compares it against 1 before a gated reuse of
  that wrapper. The sensor write of this wind field is `0x004c903c`.
- **R+0xc is nonzero (word):** `0x0c0f7334`–`0x0c0f7338`
  reads word R+0x24 and halfword R+0x16 and calls `0x0c0f8174`.
  This establishes arguments passed, not that both affect the result.
- **R+8 equals 1 (word):** `0x0c0f739a` reads byte R+0x2a (E+0x36). The [`NOISE_STATUS_*` field](sensor-event-state-labels.md) has five scored states, distinct from the separate `ENV_NOISE_STATUS_*` classification and the wind status. The disabled branch writes 5 (`QTY`) without setting this flag. On the sensor side, `0x004c91b4` writes the noise-status byte in the lane-relative slot, and `0x004c91c6` sets its flag. On the MCU side, `0x0c0f73a2` forwards the candidate to `0x0c0756e0`; if the current status differs, the path calls the local status setter `0x0c07569c` and state mapper `0x0c074ef0`. That mapper writes to `0x200c8185` and `0x200ce561`: for inputs 0–4 the two tables are [7, 7, 7, 5, 1] and [1, 1, 0, 0, 0], respectively; outside that range it writes 5 and 0. This does not identify UI labels or show under what real acoustic conditions the values occur.

Reproduce the anchors (reads only):

```sh
python3 analysis/verify_sensor_results.py path/to/unpacked.bin
```

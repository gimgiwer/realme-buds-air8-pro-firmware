# Main XIP: ear-scan, ANC and audio startup labels

English | [Русский](xip-label-neighbors.ru.md) · [Byte evidence](byte-evidence.md) · [Other XIP labels](xip-tables.md)

This pass classifies **491 bytes** in the **1.1.0.90** unpacked image. All 13 text starts are read by identified consumers. File ranges are half-open, include each final NUL and any alignment *between* included strings, and exclude trailing alignment. Code addresses use the Thumb XIP view.

| Unpacked file range | Bytes | What reads it |
| --- | ---: | --- |
| `0x1a632c..0x1a6393` | 103 | Ear-canal scan initializer: version and its format at `0x0c093d1a..0x0c093d1e`. |
| `0x1a85f8..0x1a8615` | 29 | ANC assist sync-handler lookup: index-out-of-range format at `0x0c0f6260`. |
| `0x1a86b0..0x1a86cc` | 28 | Shared null ANC result format: `0x0c0f7b02` and `0x0c0f7ef4`. |
| `0x1a86d4..0x1a86e6` | 18 | FIR leak registration name: `0x0c0f7b18`. |
| `0x1a8710..0x1a8723` | 19 | Custom leak registration name: `0x0c0f7f38`. |
| `0x1a99e4..0x1a9a2e` | 74 | Capacitive SDM calibration range format: `0x0c10f5ce` and `0x0c10f5d6`. |
| `0x1a9a30..0x1a9b0c` | 220 | Six MCPP audio client startup formats, from server selection to separate capture/playback readiness checks. |

See also: [XIP audio labels and callers](xip-label-dispatch.md).

## Ear-canal scan and ANC

- **Ear-canal scan:** `0x0c0928cc` calls the initializer at `0x0c093d18`. It loads `OPLUS_REALME_AEQ_V2.2.12@2024-11-25-11-00!` and the format naming `aeq_ecd_init` as two distinct arguments. This is the library identifier, not the OTA release date or the current EQ setting. See [hearing test and ear-canal scan](hearing-and-ear-scan.md).
- **ANC assist names versus callbacks:** The callers supply `fir_anc_open_leak` and `custom_leak_detect` to the registrar at `0x0c0f621c`. It stores the name pointer and a separate word in an eight-byte RAM slot in the array at `0x200e7204`, at `0x0c0f6224` and `0x0c0f622c`. The two names are registration labels, not callbacks or evidence that either mode ran. The sync-handler getter at `0x0c0f624c` tests an internal index against 31; in range it reads the descriptor's word at +8. That limit does not give the number of registered handlers.
- **Missing result versus leakage measurement:** The FIR and custom leakage callbacks branch to the same diagnostic text on a null result member at object offset +4. The branch points are `0x0c0f7afa` and `0x0c0f7df0`. This is not a classification of a good or poor seal.
- **Capacitive calibration:** Four failing comparisons in `0x0c10f4fe..0x0c10f566` converge on two blocks that load the same format and pass the raw word as the numeric argument. These are [strict SDM calibration bounds](capsensor.md#calibration-is-a-separate-state-machine), not live wear thresholds.

## MCPP: distinct startup checks

The MCU-side audio setup at `0x0c110516` initializes its client via `0x0c10fad4`, installs the result callback `0x0c1103f4`, then calls the readiness checker at `0x0c110522` → `0x0c10fc28`. This is the client associated with [sensor result delivery](sensor-results.md), not a wireless audio negotiation step.

- The server-selector checks reuse the format at `0x1a9a30`; a separate zero mutex-handle result uses `0x1a9a4c`. If a client record is already active, the four input bytes are compared with stored bytes at +`0x1b0..0x1b3`. A mismatch goes to the format at `0x1a9a64` instead of taking the unchanged-configuration return.
- The readiness checker uses a different diagnostic at `0x1a9aa0` for an inactive record. Each of the capture and playback checks can skip polling if its path is disabled or if the selected endpoint equals the local selector. Each polling loop requests delay argument 1 and compares its own iteration count against **3,002**: capture at `0x0c10fc54..0x0c10fc62`, playback at `0x0c10fc8c..0x0c10fc9a`. On this equality each goes to its own diagnostic block, using `0x1a9ad4` for capture and `0x1a9af0` for playback. The count is not a measured startup time, nor evidence that a secondary core hung in use.

Run `python3 -B analysis/verify_xip_label_neighbors.py unpacked.bin` with Capstone 5. The [read-only checker](../analysis/verify_xip_label_neighbors.py) checks the digest, text and boundaries, literal loads, and selected registration, calibration and readiness instructions. It does not execute the image or test the device.

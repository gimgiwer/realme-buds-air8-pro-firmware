# Main XIP: peripheral and diagnostic callback dispatch

English | [Русский](xip-peripheral-dispatch.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Verified islands within unpacked file range `0x0cd0ee..0x0d2e54` of firmware **1.1.0.90**. Add `0x0c018000` for the Main MCU instruction view or `0x2c018000` for the flash data view. File intervals are half-open. The findings are static: they do not prove which callbacks are used in a normal session or how the product UI labels their behaviors.

See also: [Local XIP audio state and callbacks](xip-audio-state-islands.md).

## Named catalogue and callable entries

The veneer at `0x0c0eae54` supplies the label `TL_` and pointer `0x2c21c698` (file `0x204698`) to registration helper `0x0c0f1f58`. The latter checks four 12-byte RAM slots starting at `0x200e04bc`; it stores the label arguments and catalogue pointer in the first free slot. This slot count is not a count of catalogue entries.

The catalogue consumer loads the table pointer at `0x0c0f178a` and advances in 16-byte steps at `0x0c0f1856`. At `0x0c0f1866` it reads row `+0x00`, and the handler at row `+0x0c` passes from the load at `0x0c0f1902` to the indirect call at `0x0c0f1922`. Each selected row has two equal pointers to its ASCII name, a numeric field, and an odd Thumb handler. A name is evidence for how a routine is registered, not a guarantee of its effect.

| Diagnostic name | Unpacked row | Thumb entry, bit 0 cleared |
|---|---|---|
| `NTCTEMP` | `0x204998` | `0x0c0e583c` |
| `COMMONCHARGE` | `0x2049b8` | `0x0c0e5990` |
| `DEFAULTCHARGE` | `0x2049c8` | `0x0c0e5a50` |
| `TOUCHSET` | `0x204a18` | `0x0c0e5604` |
| `SET_MICST` | `0x204ba8` | `0x0c0eac14` |
| `SET_HFMICST` | `0x204bb8` | `0x0c0e6d0c` |
| `GETSLIDE` | `0x204f28` | `0x0c0e6544` |
| `GETBOXSTATE` | `0x204f38` | `0x0c0e71bc` |
| `GETKEYSTATE` | `0x204f48` | `0x0c0e703c` |

These rows are witness data outside the scoped window, not new byte-index annotations. Together with the separately proven slide setter `0x0c0eae30`, they supply ten Thumb-walk seeds. No neighboring catalogue entry is implied by these seeds.

## What the scoped callbacks actually touch

- **Temperature.** `NTCTEMP` calls the already documented shared conversion routine `0x0c07dd0c` at `0x0c0e586a`. It reads the result as a signed halfword at `0x0c0e586e`, uses its low byte and ORs in `0x80` on a negative result at `0x0c0e587a`. The formatted path uses `%s=%02x`. This is a readout representation, not a second temperature conversion or a charge cutoff.
- **Charge labels.** `COMMONCHARGE` and `DEFAULTCHARGE` read literal pointers to `common_charge` and `default_charge` at `0x0c0e59a8` and `0x0c0e5a68`; both use `%s=%s`. Those branches format fixed labels rather than measure current or change the charging policy.
- **Slide readout.** The capsensor callback tails to `0x0c0eae30` from `0x0c0fed64` and `0x0c0fed74`; the setter stores its byte into `0x200e048e`. `GETSLIDE` reads that same byte at `0x0c0e655a`. The branches pair event codes 22 and 21 with stored values 2 and 1, respectively. Neither the stored values nor the diagnostic name establish physical swipe direction. Two nearby accessors instead use `0x200e048c`, so their literals are not slide-state references.
- **Microphone routines.** The selected `SET_HFMICST` arms can write a byte at `0x200ca7a9` (example store `0x0c0e6e2a`), while `SET_MICST` arms call `0x0c0eaba4` (for example `0x0c0ead32`). Its qualifying branch stores a configuration word at `0x200ce338` using the store at `0x0c0eabba` and the base `0x200ce334`. These distinct storage paths do not identify a live microphone channel or prove that either mode is enabled.
- **Case and key diagnostics.** A `GETBOXSTATE` arm calls the existing case state helper `0x0c07fdfc` at `0x0c0e7254`. `GETKEYSTATE` can call the input dispatch helper `0x0c082984` at `0x0c0e715c`; it is not uniformly a passive getter. These call sites do not establish a physical button, side, or availability in the consumer app.

## Inline tables and consumed literals

All six branch tables are bounded by Thumb comparisons. At each `TBB`, the target is **instruction address + 4 + twice the unsigned table byte**. Do not align that instruction address down to a four-byte boundary. The two three-entry tables each have a separate following zero byte; neither padding byte belongs to the table.

| Instruction VA | Unpacked table | Entries | Annotation ID |
|---|---|---:|---|
| `0x0c0e6d70` | `0x0ced74..0x0ced77` | 3 | `xip-hf-mic-tbb-3` |
| `0x0c0e6d84` | `0x0ced88..0x0ced8c` | 4 | `xip-hf-mic-tbb-4` |
| `0x0c0e705a` | `0x0cf05e..0x0cf066` | 8 | `xip-key-state-tbb-8` |
| `0x0c0e71da` | `0x0cf1de..0x0cf1e2` | 4 | `xip-box-state-tbb-4` |
| `0x0c0eac78` | `0x0d2c7c..0x0d2c7f` | 3 | `xip-mic-tbb-3` |
| `0x0c0eac8c` | `0x0d2c90..0x0d2c94` | 4 | `xip-mic-tbb-4` |

Each other span has at least one established PC-relative load per word:

| Unpacked range | Annotation ID |
|---|---|
| `0x0cd98c..0x0cd990` | `xip-ntc-report-format-literal` |
| `0x0cda48..0x0cda50` | `xip-common-charge-literals` |
| `0x0cdb10..0x0cdb18` | `xip-default-charge-literals` |
| `0x0ce654..0x0ce65c` | `xip-slide-report-literals` |
| `0x0cef04..0x0cef0c` | `xip-hf-mic-literals` |
| `0x0d2c00..0x0d2c14` | `xip-mic-mode-literals` |
| `0x0d2e28..0x0d2e30` | `xip-mic-report-literals` |
| `0x0d2e38..0x0d2e3c` | `xip-slide-store-literal` |
| `0x0d2e44..0x0d2e48` | `xip-adjacent-state-store-literal` |
| `0x0d2e50..0x0d2e54` | `xip-adjacent-state-read-literal` |

The 16 non-overlapping data spans total **102 bytes**. The scoped walk uses known seeds and table destinations, not a linear sweep. Newly visited Thumb bytes remain candidates; the original window is not fully classified.

```sh
python3 analysis/verify_xip_peripheral_dispatch.py unpacked.bin
```

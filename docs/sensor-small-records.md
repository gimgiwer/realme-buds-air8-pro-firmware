# Sensor hub: small layout records and build banner

[Русский](sensor-small-records.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static observations for unpacked firmware **1.1.0.90**. Unpacked file ranges below are half-open. This pass adds **149 typed bytes in four disjoint spans**. It does not interpret protection fields, assign uses to unexplained values or add instruction roots.

## Embedded image layout

Three words in the nested header at `0x1c8e10` match the layout independently documented in the [sensor directory](firmware-map.md#sensor-hub-directory):

| Unpacked range | Value | Evidence |
| --- | --- | --- |
| `[0x1c8e1c, 0x1c8e20)` | `0x20306cac` | Exact match to the destination of sensor record 3 and the pointer used by the build-banner call below; this does not establish a separate consumer of the header field. |
| `[0x1c8e24, 0x1c8e30)` | `0x33164, 0x90, 0x48` | Three little-endian words for nested image extent, first payload offset, and first load-record offset. They place the six 12-byte records at `[0x1c8e58, 0x1c8ea0)` and the whole nested image at `[0x1c8e10, 0x1fbf74)`. |
| `[0x1c8e34, 0x1c8e42)` | `.code_seg_map` + NUL | The `p` sits at `0x1c8e40` and the first NUL at `0x1c8e41`. This is the complete label, not a 12-byte `.code_seg_ma` string. Adjacent words are not named by this finding. |

The already annotated 72-byte load directory is not counted again. This documents the physical layout of the known image, not the full header format.

## Sensor build banner

Sensor record 3 maps `[0x1fbef8, 0x1fbf70)` to `0x20306cac`. Within it, `[0x1fbef8, 0x1fbf6f)` is a single NUL-terminated banner: an initial newline, then five newline-terminated fields.

| Field | Stored value |
| --- | --- |
| CHIP | `best1502p` |
| CHIP_SUBSYS | `sensor_hub` |
| KERNEL | `RTX5` |
| BUILD_DATE | `Jul 28 2026 16:36:59` |
| REV_INFO | `5dd27352-dirty:sensor_hub` |

These are the values in the firmware, not a claim about a timezone or access to the named source tree. The diagnostic setup call at `0x00546d20` reaches `0x005433d8`. At `0x00543416` it loads the banner pointer from the literal at `0x00543470` and passes it to `0x00555194`. That routine reads one byte at a time until NUL and returns the byte count excluding NUL. The caller copies that length to `r1`, reloads the same pointer into `r0`, and invokes the diagnostic output routine `0x005432f0` at `0x00543420`. In this image that is **118 text bytes**; the read reaches the NUL at `0x1fbf6e`. The final byte of the loaded record at `0x1fbf6f` is outside the demonstrated read and is left untyped.

No positive consumer was found for segment 1's 32 bytes or the remaining segment 5 data in this pass. They stay unclassified. Reproduce the layout and Thumb-reference checks with `python3 analysis/verify_sensor_small_records.py unpacked.bin` (Capstone).

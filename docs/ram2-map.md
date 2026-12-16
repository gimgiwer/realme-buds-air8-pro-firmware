# Main RAM2: utility code, jump tables and constant pools (1.1.0.90)

English | [Русский](ram2-map.ru.md) · [Byte evidence](byte-evidence.md) · [Firmware map](firmware-map.md)

The formerly unclassified RAM2 interval `0x00e8a8..0x012dc0` contains ordinary string, formatting and floating-point helpers, interleaved with data. This pass proves **21 entry points** and **428 bytes of data** in ten disjoint spans. It does not classify the interval as one contiguous function or all its bytes as code.

All file intervals are half-open in the unpacked image. For RAM2, file `0x00b5a8` loads at `0x200b9b20` and has instruction alias `0x002b9b20`. The difference between load and instruction views is `0x1fe00000`. Both formatter tables store odd instruction-alias pointers, not load addresses or PC-relative displacements.

See also: [RAM2 library helpers](ram2-utilities.md).

See also: [RAM2 angle reduction for sine and cosine](ram2-f64-medium-angle-reduction.md).

## Grounded entries

The XIP stubs below preserve `r0`, load an odd target into `ip`, and branch there. Each row has an example direct caller, the stub, and the exact unpacked entry. Behavioral labels describe the observed operation, not a recovered SDK symbol or source version.

| Example call site | XIP veneer | Thumb pointer | File entry | Observed operation |
| --- | --- | --- | --- | --- |
| `0x0c093aca` | `0x0c1b53c0` | `0x002bd679` | `0x00f100` | Stream text output with appended newline |
| `0x0c08d7dc` | `0x0c1b54a0` | `0x002bd949` | `0x00f3d0` | Copy through NUL, return the original destination |
| `0x0c1b3d24` | `0x0c1b5860` | `0x002c056d` | `0x011ff4` | Round float toward negative infinity (`vrintm.f32`) |
| `0x0c0e7914` | `0x0c1b5910` | `0x002bd97d` | `0x00f404` | Allocate and duplicate a NUL-terminated string |
| `0x0c0e9f9a` | `0x0c1b5940` | `0x002bd809` | `0x00f290` | Format-driven input from a string |
| `0x0c150ce6` | `0x0c1b5a50` | `0x002bd8eb` | `0x00f372` | Copy through NUL, return the destination terminator |
| `0x0c07589c` | `0x0c1b5b60` | `0x002bd935` | `0x00f3bc` | Compare two strings up to mismatch or NUL |
| `0x0c078fdc` | `0x0c1b5b70` | `0x002bd9b7` | `0x00f43e` | Count bytes before NUL |
| `0x0c0e6fac` | `0x0c1b5d00` | `0x002bd91b` | `0x00f3a2` | Find first matching byte in a string |
| `0x0c1b2eae` | `0x0c1b5da0` | `0x002c0a89` | `0x012510` | Double-precision trigonometric argument reduction |
| `0x0c093ecc` | `0x0c1b6040` | `0x002c0575` | `0x011ffc` | Float square-root wrapper (`vsqrt.f32` at `0x002c05c4`) |
| `0x0c0f177a` | `0x0c1b6240` | `0x002bd9c7` | `0x00f44e` | Length-bounded string comparison |
| `0x0c093400` | `0x0c1b6260` | `0x002bd56d` | `0x00eff4` | Format-driven output |
| `0x0c174f4e` | `0x0c1b6270` | `0x002bd8fd` | `0x00f384` | Append a NUL-terminated string |
| `0x0c1b2ec8` | `0x0c1b63d0` | `0x002c0679` | `0x012100` | Cosine-like polynomial kernel |
| `0x0c1b2f00` | `0x0c1b6420` | `0x002c08f9` | `0x012380` | Sine-like polynomial kernel |
| `0x0c173e9c` | `0x0c1b6570` | `0x002bd959` | `0x00f3e0` | Count prefix bytes outside a supplied character set |

Four more entries are grounded by ordinary formatter callback preparation:

- `0x002bcfbb` (file `0x00ea42`) is loaded at `0x002bd216` and passed to `0x002bd320`. The callee keeps it in `sl` and invokes it at `0x002bd526` to emit a byte sequence.
- `0x002bd883` (file `0x00f30a`) is loaded at `0x002bd826` and installed in the string-input descriptor at `0x002bd82c`. It returns zero.
- `0x002bfdff` and `0x002bfe79` (files `0x011886` and `0x011900`) are loaded at `0x002bfed6` and `0x002bfeda` into the input formatter's workspace. The former puts a character back in the input buffer; the latter restores its saved cursor or marks the buffer exhausted. For example, `0x002bff16..0x002bff1c` reloads and invokes the latter pointer.

## Bounded dispatch and proven data

The output path runs `0x002bd56c` → `0x002bcfe0` → `0x002bd320`. At `0x002bd352` it subtracts `0x63`, rejects unsigned indices above `0x15`, and uses `ldr.w pc,[r1,r3,lsl #2]` at `0x002bd35c`. The input path runs `0x002bd808` → `0x002bfeb4`. At `0x002bffbc` it subtracts `0x58`, rejects indices above `0x20`, and dispatches at `0x002bffc6`. The tables have **22 and 33 words**, with **8 and 11 distinct targets** respectively. The target arms are inside their respective routines, not 55 new functions.

| Unpacked range | Bytes | Annotation ID | Why data |
| --- | ---: | --- | --- |
| `0x00eca8..0x00ecc8` | 32 | `ram2-format-output-literals` | Eight words loaded by the output implementation, including its callback pointer |
| `0x00ede8..0x00ee40` | 88 | `ram2-format-output-dispatch` | 22 absolute Thumb pointers after the bounded PC load |
| `0x00f020..0x00f024` | 4 | `ram2-format-wrapper-literal` | Context pointer loaded at `0x002bd56e` |
| `0x00f2e0..0x00f2e8` | 8 | `ram2-format-input-wrapper-literals` | Callback and context loads at `0x002bd826` and `0x002bd83a` |
| `0x00f410..0x00f414` | 4 | `ram2-duplicate-string-literal` | Context pointer loaded at `0x002bd97c` |
| `0x011a54..0x011ad8` | 132 | `ram2-format-input-dispatch` | 33 absolute Thumb pointers after the bounded PC load |
| `0x011bec..0x011bfc` | 16 | `ram2-format-input-literals` | Four input formatter literals, including both callback pointers |
| `0x012044..0x01204c` | 8 | `ram2-sqrt-wrapper-literals` | Mode pointer and zero float from `0x002c0582` and `0x002c0596` |
| `0x012328..0x01237c` | 84 | `ram2-cosine-kernel-constants` | Six binary64 coefficients, two double literals, five high-word constants |
| `0x0124d8..0x01250c` | 52 | `ram2-sine-kernel-constants` | Six binary64 coefficients and one high-word constant |

The two numeric pools are instruction operands, not a detected data pattern. Each coefficient comes from an `adr` followed by `ldrd`, and each other word has an explicit consumer. The cosine-like pool contains a coefficient near 1/24; the sine-like pool contains a coefficient near 1/6 and its code subtracts the corresponding term. The quadrant dispatcher at `0x0c1b2eae..0x0c1b2f10` calls the reduction helper, masks to two quadrant bits and selects those two kernels with sign handling. These names describe the arithmetic without claiming a particular library build.

## Reproduce

Run `python3 analysis/verify_ram2_map.py unpacked.bin` with Capstone 5. The [verifier](../analysis/verify_ram2_map.py) checks caller instructions, stub bytes and pointers, all 55 table words, each proven data load and the physical RAM2 location. The existing conservative Thumb walk with these 21 added roots and two typed tables raises coverage inside the 17,688-byte interval from 0 to **6,400 Thumb-candidate bytes**. The ten data spans cover **428 distinct bytes** and do not intersect those candidate bytes. **10,860 bytes remain unclassified** in this interval. A visited instruction does not prove execution on hardware.

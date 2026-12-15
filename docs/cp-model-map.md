# CP slot 0: Elevoc package and adjacent tables

[Русский](cp-model-map.ru.md) · [Call audio](call-audio.md) · [Image map](firmware-map.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90**, CP data slot 0 occupies **59,512 bytes**, from unpacked offsets `0x042180..0x0509f8`. The load directory maps this span to `0x20010300..0x2001eb78`. All ranges below include their start and exclude their end. This pass identifies **56,064 bounded opaque model bytes**, **3,156 documented data bytes**, and **292 unassigned bytes**. It does not interpret or export model tensors.

See also: [CP slot 0 module code](cp0-code.md).

## What the provider returns

The name compare at `0x002075cc` selects `mdl.elevoc.ns.xtm_vpu_4ch`. On a match, `0x002075fc..0x00207600` copies three words from file offset `0x04fd64` to the caller's result: `(0x200103b0, 0x0000db00, 0x2001deb0)`. The first is a data pointer, the second is a size, and the third is the pointer to the display label, also loaded for the model-list diagnostic at `0x002075e8`. The preceding word at `0x04fd60` points to the lookup name and is **not** included in the three-word copy.

This bounds the package exactly at `0x042230..0x04fd30`. It starts with the four bytes `EM2 `. The little-endian word at `0x042240` equals the provider's size, `0xdb00`. No consumer of that header word was verified; neither the remaining header words nor internal records are assigned meanings here. The label immediately afterward contains `ep199`; the MCU operation-registration diagnostic at `0x002b2c86` contains `ep119`. These are separate strings and do not establish training history.

## Metadata and diagnostic records

| Unpacked range | Confirmed contents |
| --- | --- |
| `0x042184..0x042230` | Provider lookup and diagnostic strings, with NULs and zero fill between strings |
| `0x042230..0x04fd30` | Bounded opaque package described above |
| `0x04fd30..0x04fd60` | NUL-terminated display label and trailing zero fill |
| `0x04fd60..0x04fd70` | Lookup name pointer and three-word provider result |
| `0x04fd70..0x04ff4c` | Operator names and diagnostics, including FFT and adaptive-filter messages |
| `0x04ff4c..0x04ff58` | Three Thumb callbacks; the pointer to this record is installed at `0x00205690` |
| `0x04ff58..0x050130` | Module diagnostics, including the 257-bin post-filter message |
| `0x050130..0x050270` | 40 post-filter descriptors; see below |
| `0x050270..0x050290` | Names `ns_3mic_vpu` and `enn_xtm_ns_3mask`, with NULs and zero fill |
| `0x050290..0x05029c` | Three Thumb callbacks; the pointer to this record is installed at `0x002070ea` |
| `0x05029c..0x0503ec` | CP diagnostic strings and zero fill |
| `0x0503ec..0x0503f4` | Profiling count and maximum initialized to zero; increment at `0x00200a86`, max update at `0x00200a7c` |
| `0x0503f8..0x050400` | 64-bit profiling sum, initialized to zero; carry at `0x00200a74` |
| `0x050400..0x050414` | Five-word descriptor for CP job 1, passed at `0x00207520`; work callback `0x00200a4c` |
| `0x050414..0x050418` | Profiling minimum initialized to `0xffffffff`; unsigned minimum update at `0x00200a9c`. **Not padding.** |
| `0x050418..0x050464` | CP helper names, NUL terminators and trailing zero fill |

At `0x002067bc..0x002067c4`, the 257-bin post-filter path sets the descriptor count to 40. The helper `0x0c105d24` loads each 8-byte `(first_bin, count)` pair and uses it to address the corresponding contiguous input interval. Float coefficients come from a **separate pointer** (`0x200cc610` at the call at `0x00206cc0`). The first pair is `(1, 4)`, the last `(234, 23)`; every interval ends at or before 257. These 320 bytes describe bin layout, not model weights or EQ presets.

## Fixed-point inputs outside the package

| Unpacked range | Direct instruction evidence |
| --- | --- |
| `0x050480..0x0504f8` | 60 halfwords: first read at `0x0020bce8`, then reads in steps of 2 through base+0x76 at `0x0020bcf8..0x0020bd0a` |
| `0x050544..0x050634` and `0x05066c..0x05075c` | Two 120-halfword arrays selected at `0x0020deac` / `0x0020deb6` and multiplied at `0x0020ded6..0x0020df0c` |
| `0x05065c..0x05066c` and `0x050784..0x050794` | Two 8-halfword alternatives selected at `0x0020e00c..0x0020e020` for the same loop |
| `0x0507f8..0x0508e8` | 120 signed halfwords: end pointer base+240 at `0x0020cfac`, step of 2 at `0x0020cfb0` |
| `0x0508e8..0x0509e8` | Halfword lookup; index mask `0x7f` at `0x0020d7b0` defines the 128-entry addressable range |
| `0x0509e8..0x0509f8` | Two sets of four signed halfwords; reads at offsets 0, 2, 4 and 6, for example `0x0020a03e` / `0x0020a018` for the first term of each |

These table bounds come from the reads and loop limits; they do not establish a physical response or tuning purpose for every coefficient. The following **remain unassigned**: `0x042180..0x042184`, `0x0503f4..0x0503f8`, `0x050464..0x050480`, `0x0504f8..0x050544`, `0x050634..0x05065c`, `0x05075c..0x050784`, `0x050794..0x0507f8`. A literal reference to a constant in one gap is not enough to label the whole gap, and zero bytes alone do not prove padding.

**Check:** `python3 analysis/verify_cp_model_map.py unpacked.bin` (Capstone 5). It pins the digest, checks references and boundaries, and reports the three byte counts without exporting any package bytes or running firmware.

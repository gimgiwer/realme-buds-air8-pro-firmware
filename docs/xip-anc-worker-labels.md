# Main XIP: Elevoc audio-operator labels and registry diagnostics

English | [Русский](xip-anc-worker-labels.ru.md) · [Byte evidence](byte-evidence.md) · [CP slot 0](cp0-code.md) · [Call audio](call-audio.md)

This pass types **841 bytes and 24 strings** in the unpacked **1.1.0.90** image. These strings are used by the local Elevoc call-audio plugin's operator registry, constructors and run callbacks. They do not label consumer ANC modes. The ranges are half-open file offsets and include each final NUL and confirmed internal alignment, but not trailing alignment.

| Unpacked file range | Bytes | Referenced data |
| --- | ---: | --- |
| `0x1a2124..0x1a22b5` | 401 | Nine MCU-side operator registry diagnostics, covering registration and lookup. |
| `0x1a2578..0x1a266d` | 245 | The lower-case `conv1` temporary context tag and five CONV1 diagnostics. |
| `0x1a2678..0x1a267e` | 6 | `CONV1`, display name stored in the operator record. |
| `0x1a275c..0x1a2798` | 60 | `gru_layer` temporary context tag, a parameter diagnostic, and `GRU` display name. |
| `0x1a28b8..0x1a28f0` | 56 | Reshape input-type diagnostic and `RESHAPE` display name. |
| `0x1a2928..0x1a296c` | 68 | Two VMUL run diagnostics for input type; excludes the separately mapped singleton diagnostic. |
| `0x1a298c..0x1a2991` | 5 | `VMUL` display name, separate from the following thread name. |

See also: [XIP codec worker labels](xip-codec-worker-labels.md).

See also: [ANC gain table and local lookup](xip-anc-local-gain-lookup.md).

## Registry names are not dispatch keys

The stock CP initialization entry at `0x00207638` supplies **four** record pointers, in the order CONV1, RESHAPE, GRU, VMUL. The MCU registry copies 12-byte records at `0x0c108c16..0x0c108c20`. Its capacity of 32 records is a separate bound, not a count of the operators registered by this call.

Each record has the numeric operator ID at +0, an odd constructor pointer at +4, and the display-name pointer at +8. The lookup at `0x0c108d2e` compares the halfword IDs; the matching path then reads the constructor at `0x0c108d3e`. The string at +8 instead participates in a duplicate-registration diagnostic through the load at `0x0c108c62`. The four names therefore describe the records, but they are not the keys compared by this dispatcher. See [CP slot 0](cp0-code.md) for the corresponding constructor and callback pointers.

## Two temporary tags and the run diagnostics

- **CONV1 and GRU:** At `0x00208b72` and `0x0020924e`, the respective constructors pass the lower-case tags `conv1` and `gru_layer` to a CP veneer. Its MCU destination writes the tag to the first word of the temporary context at `0x0c106b88`. This is a separate use from the upper-case registry display names. The CONV1 diagnostics cover channel and type consistency, concatenation, weight layout and configuration; they do not inventory active model layers.
- **RESHAPE and VMUL:** The reshape run routine loads its input-type format at `0x0020922e`. The VMUL run routine loads the input-0 format at `0x002094a6` and reuses the second format at `0x002094c6` and `0x002095ae`. These strings describe internal branches in the linked audio operators, not a list of supported public input formats or evidence that these branches ran.

Run `python3 -B analysis/verify_xip_anc_worker_labels.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_anc_worker_labels.py) validates the digest, text and boundaries, CP and MCU literal consumers, the four descriptors and selected registry/context instructions. It does not execute the image, load an external model, or observe live audio.

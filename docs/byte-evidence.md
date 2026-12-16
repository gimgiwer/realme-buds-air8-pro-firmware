# Byte evidence and remaining gaps

English | [Русский](byte-evidence.ru.md) · [Firmware map](firmware-map.md) · [README](../README.md)

The repository has two distinct byte coordinate spaces: **1,454,206 bytes in the original OTA** and **2,377,308 bytes in the unpacked image**. Both can now be queried at any file offset. This is full **address coverage**, not full knowledge of function boundaries, field meanings, or execution on an earbud.

## Query a byte or export the whole index

The [indexer](../analysis/byte_index.py) checks the selected image's SHA-256. It prints half-open ranges that jointly cover the image exactly once. Unpacked mode uses Capstone 5; OTA mode needs only Python. The reports are text, and neither mode executes the firmware.

```sh
python3 -B analysis/byte_index.py --ota --offset 0x163050 'realme Buds Air8 Pro&643&1.1.0.90.bin'
python3 -B analysis/byte_index.py unpacked.bin --offset 0x1ad7e0
python3 -B analysis/byte_index.py unpacked.bin --summary
python3 -B analysis/byte_index.py unpacked.bin > byte-index.tsv
```

The first query locates the OTA checksum line; the second locates the first of 101 battery-gauge threshold words. A point query also prints the raw byte at that offset. The unpacked export gives the physical region, the region's load/view address at the start of the row (when known), the evidence class and any documented annotation. Source paths in that export are relative to `docs/`. A load address or code alias alone does not establish a byte's role.

Use `--by-region` to see which areas contain the most unclassified bytes. Use `--unclassified` to list only those ranges in the unpacked image. This filtered report deliberately has gaps.

The [per-region snapshot](coverage-report.md) lists all 44 regions and ranks the largest unresolved spans.

## Counts, not estimates of functions finished

| Input | Class | Bytes | Meaning |
| --- | --- | ---: | --- |
| OTA | `container-field` | 373 | Preamble, length words, LZMA headers and the two trailer lines. |
| OTA | `compressed-stream` | 1,453,833 | Coded bodies of the 19 streams. Several compressed bits may influence multiple output bytes; there is no one-to-one byte mapping. |
| Unpacked | `documented-data` | 393,392 | Data ranges linked to evidence, including SBC storage, directories, tables and alignment. Not all records in a documented span have consumer-facing meanings. |
| Unpacked | `bounded-opaque` | 74,052 | Exact stored interval with a proven consumer, but the interior is not interpreted. |
| Unpacked | `thumb-candidate` | 817,076 | Decoded by the conservative seeded Thumb walk; may contain false positives and does not establish runtime reachability. |
| Unpacked | `conflict` | 0 | Bytes with both a data annotation and a walk hit. A conflict is a review queue, not proof of code. |
| Unpacked | `unclassified` | 1,092,788 | Physically mapped but outside this registry of documented data and the current walk. Includes missing indirect paths and as-yet-unindexed data. |

The unpacked classes are mutually exclusive. Notably, `documented-data` reflects registered spans, not all known data in the repository. The walk can miss code because it does not resolve all indirect calls or untyped tables; decoding data as plausible Thumb does not turn it into code. When adding an annotation, identify its precise endpoints, evidence source and limits. Keep broad region names separate from assigned per-byte roles.

## Why a Thumb hit was removed

The walk first appeared to find a branch from `0x0c16b42c` into `0x22c3b0..0x22c3b4`, inside a verified [SBC storage run](prompt-assets.md). Checking the predecessor gave a better explanation: PC-relative loads at `0x0c16b41c`, `0x0c16b41e` and `0x0c16b420` read three words at `0x153428..0x153434`. The middle word only looks like a branch if those literal bytes are disassembled. The walk now stops on this proven literal pool; it no longer reports the SBC bytes as code. This fixes one false positive, not every possible data-as-code hit.

## What another source would answer

| Open question | What the image shows now | Evidence that would answer it |
| --- | --- | --- |
| Why did LHDC lossless fail in the owner's test? | The owner tested it without success; no dedicated lossless decoder is selected in the inspected [stock path](lhdc-lossless.md). | An opted-in source-side trace could distinguish advertised codec from the configuration actually accepted. Bit-perfect output is a separate claim requiring a known PCM input and a matching **digital** output comparison. |
| Does LE Audio carry media or calls? | GATT records alone do not prove LE Audio; the [call path](call-audio.md) proves ordinary CVSD/mSBC paths, not a live LC3 stream. | An opted-in trace of a known session showing the actual transport and stream configuration. |
| Which ANC, fit and spatial branches run in a listening session? | [Sensor results and FIR](sensor-callbacks.md) and [spatial processing](spatial-audio.md) give branch conditions, not measured output or app mode labels. | Matching device/app state and a controlled observation for each setting. A physical measurement is needed for acoustic effect and channel identity; code alone is not a measurement. |
| What does the case LED do, and what drives it? | The vendor guide describes visible behavior; this is the [earbud image](battery-reporting.md#case-level-status-bit-and-physical-led), not the separate case firmware. | Observations across charge levels for behavior; a documented case-firmware image or board evidence for implementation and pin identity. |
| What changed between releases or lives outside the OTA? | Only one release's physical payload and load layout are available here. | A second firmware image with version and provenance, and a separate authorized artifact for any component outside this OTA. |

None of these observations were made during this static pass. They are evidence requirements, not claims that a feature works or a request to capture data.

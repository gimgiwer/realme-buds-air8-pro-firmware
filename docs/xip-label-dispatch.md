# Main XIP: prompt dispatch and the shared clip catalogue

English | [Русский](xip-label-dispatch.ru.md) · [Byte evidence](byte-evidence.md) · [Prompt queue](prompt-queue.md) · [SBC assets](prompt-assets.md)

In **1.1.0.90**, the fixed sound resolver and the separate catalogue path use the **same 24 nonempty 16 kHz clips**. The resolver also links one ID to the standalone **32 kHz** bank. The different dispatch tables, clip pointers and diagnostic names are not evidence that a sound was played. This is static analysis of the unpacked image.

See also: [XIP calibration and audio records](xip-label-middle.md).

See also: [XIP timer and audio labels](xip-timer-audio-labels.md).

## Three different indices

| Index | Bounded instruction and type | PC base | Unpacked file range |
| --- | --- | --- | --- |
| Audio mailbox module 1 operation, 0–11 | `0x0c0ff92e` TBB, 12 byte offsets | `0x0c0ff932` | `0x0e7932..0x0e793e` |
| Prompt queue request type, 0–11 | `0x0c1aaea6` TBH, 12 halfword offsets | `0x0c1aaeaa` | `0x192eaa..0x192ec2` |
| Fixed sound ID, 0–94 | `0x0c1ab650` TBH, 95 halfword offsets | `0x0c1ab654` | `0x193654..0x193712` |

The destination in each table is **PC base + 2 × unsigned entry**. Each has a preceding unsigned upper-bound check. These are offsets, not pointers, opcodes or data padding. All ranges are half-open.

- **Mailbox:** Module 1 registers Thumb pointer `0x0c0ff8fd` at `0x0c0ffad2` through the [audio module registry](runtime-dispatch.md). Its operation slots 6 and 7 call `0x0c1abbd4` at `0x0c0ff9f2` and `0x0c0ff9fe`, with first argument 1 and 0 respectively. These are operation numbers, not IDs of sounds.
- **Queue:** The registered prompt thread calls the queue dispatcher at `0x0c1ac212`. The table's type 9 selects the diagnostic at `0x0c1ab0c4`; the separate ordinary head path checks type 9 before dispatch and branches to the queued callback at `0x0c1aaf1a`. The same number has two different routes.
- **Resolver:** At `0x0c1abc56` the setup branches on sound ID `0x16` to use the catalogue path; the other path calls the fixed resolver at `0x0c1abe5a`. The `0x16` entry *inside* the fixed table goes to the null default, not to the catalogue.

## Which resolver IDs have asset bytes

The checked fixed table has **31 null-pointer/zero-length defaults**, **37 non-null pointer/zero-length entries**, **26 positive 16 kHz selections**, and **one 32 kHz selection**. The numeric pairs for the ordinary per-ID branches are from the path where the map selector is zero. Those branches use the same invalid-map diagnostic on a nonzero selector. A pointer with zero length is not an alternate playable clip. The default at `0x0c1ab712` writes zero for both outputs and is also selected for IDs above 94.

The **26 IDs** with positive fixed 16 kHz selections map to **24 distinct (pointer, length) pairs**, exactly the 24 nonempty records in the 60-row catalogue. Both fields match, not just the starting addresses. The three IDs `0x52`, `0x56`, and `0x57` share the 440-byte clip at file `0x2157ec`. The 24 distinct clips hold 166,404 bytes and 3,012 SBC frames with valid header and scale-factor CRCs. Reuse does not identify a default spoken language or demonstrate a second language bank.

**Standalone bank.** ID `0x2e` reaches the accessor call at `0x0c1ab7e6`; the two output words select the entire `0x1adbcc..0x1c0168` span (75,164 bytes, 874 frames, 32 kHz). After this ID is selected the outer setup at `0x0c1abe64` also calls the custom leakage setup at `0x0c0f7f70`. That routine uses the handle saved by the `custom_leak_detect` registrar and clears working counters. This is a static association between that clip and the custom leakage path, not a record of audio reaching the speaker or an app reporting a seal result.

## Other newly typed data

| Unpacked file range | Bytes | Evidence |
| --- | ---: | --- |
| `0x060170..0x060178` | 8 | Standalone asset pointer and length loaded by the accessor. |
| `0x193984..0x193a20` | 156 | First fixed resolver literal pool: output/selector addresses and resource pointers. |
| `0x193b38..0x193b9c` | 100 | Tail resolver literal pool: selector, resource pointers, and invalid-map text pointer. |
| `0x1a58fc..0x1a597f` | 131 | Three timer names and the thread name, including internal alignment. |
| `0x1ad45c..0x1ad48b` | 47 | Two NUL-terminated formats for invalid request type and invalid map. |
| `0x234954..0x234974` | 32 | Pool descriptor: count 8, block size 12, followed by six zero attribute words. |
| `0x234974..0x23499c` | 40 | `app_prompt_handler` thread entry plus attributes. |
| `0x23499c..0x2349d8` | 60 | Three 20-byte timer descriptors: protector, wait-slave, wait-master, in storage order. |

Together with the three offset tables, these are **800 bytes**. The consumer loads account for each word in the two resolver literal pools.

Run `python3 -B analysis/verify_xip_label_dispatch.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_label_dispatch.py) validates the descriptors and the complete direct-to-catalogue crosswalk. It prints the catalogue index, file start offset, byte length and frame count for each positive 16 kHz ID. It uses the existing SBC header/scale-factor CRC routine and does not execute the image or output audio.

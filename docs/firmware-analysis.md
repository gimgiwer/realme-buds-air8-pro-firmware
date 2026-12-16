# realme Buds Air 8 Pro firmware analysis (`1.1.0.90`)

English | [Русский](firmware-analysis.ru.md) · [Firmware map](firmware-map.md) · [README](../README.md)

Technical breakdown of the stock OTA firmware (`realme Buds Air8 Pro&643&1.1.0.90.bin`) recovered from Realme Link (`com.realme.link`).

- Target binary: `realme Buds Air8 Pro&643&1.1.0.90.bin` (`1,454,206` bytes compressed, `2,377,308` bytes unpacked)
- **Build target**: Bestechnic `best1502p`; ARMv8-M Thumb code, CP support and an embedded sensor-hub image. Exact commercial silicon/package and core count are not established by the build tag alone.
- Build tag: `SW_VER=1.1.0.90`, `KERNEL=RTX5` (`RTX V5.5.1`), `BUILD_DATE=Jul 28 2026 16:38:59`, `REV_INFO=5dd27352-dirty:best1502p`
- **Project and integration**: `Realme Bach` and Tonly module identifiers are present; the binary alone does not establish the ODM relationship.

See also: [MCU initialized data](init-data-map.md).

See also: [Main XIP data tables](xip-tables.md).

See also: [Codec clock and gain tables](xip-layout.md).

## Scope and reproducibility

The static re-audit used repository commit [f3695db](https://github.com/gimgiwer/realme-buds-air8-pro-firmware/tree/f3695db3bf5879a893fbec7cdcf71ec06df19615). OTA SHA-256: `9baddb14dbb6ac945d0191bf41d907a1610528c2357f7919884ed68898a6b61f`. Unpacked SHA-256: `c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd`. All 19 chunk boundaries, sizes and output CRCs below were reproduced using Python's LZMA1 and CRC32 implementations. Selected routines were checked with Capstone 5.0.9 in ARM Thumb/M-class mode. Statements about live use or previous emulation are not results of that static re-audit.

For this image, ordinary flash code/data VA = unpacked offset + `0x2c018000`; the corresponding XIP instruction alias is offset + `0x0c018000`. Relocated SRAM sections and CP overlays need their own load-to-run mappings. For example, overlay 8 text starts at unpacked `0x39888`, loads at flash VA `0x2c051888`, and is shown using the RAM data alias `0x20000b80` for disassembly below.

Representative static checks beyond the container:

| Evidence | Validation |
| --- | --- |
| Main boot literals at unpacked `0x54..0x60` | `0x0c018015` (Thumb reset target), `0x2015c000` (MSP), `0x20159f00` (MSPLIM); stack span 8,448 B. |
| RTOS attributes | `BT_SYNC` at `0x2c21dd70`: stack `0x800`, priority 48; `audio_flinger` at `0x2c223a68`: stack `0x2800`, priority 48; `audio_flinger_cap` at `0x2c223a40`: same stack size, priority 40. |
| Elevoc and codec overlay data | Unpacked `0x42194` contains the Elevoc model family. The [provider record](cp-model-map.md) points to the full `ep199` display label at `0x4fd30`; `0x4fad0` holds a shorter label inside the bounded model package. The BES LLAC and LHDC v5 library banners are at `0x59c74` and `0x5a9ac`, respectively. |
| ANC code and coefficients | The FIR-LMS processing string and CP initialization string are both within the embedded sensor image. The main-image mode table contains 14 records of seven little-endian 32-bit fields; an accessor compares the index against 13 and uses a 28-byte stride. |
| NTC calibration table | The 91 little-endian 16-bit values at unpacked `0x1c0260` are strictly decreasing; first, middle and last are `0x061f`, `0x0352`, and `0x00df`. Temperature labels are the mapping reconstructed below, not measured temperatures. |

## Contents

1. [Container format and checksum](#1-container-format-and-checksum)
2. [Boot flow, memory map, and overlays](#2-boot-flow-memory-map-and-overlays)
3. [RTOS, threads, memory pools, and IPC](#3-rtos-threads-memory-pools-and-ipc)
4. [Audio codecs and A2DP negotiation](#4-audio-codecs-and-a2dp-negotiation)
5. [Hybrid ANC, call ENC, and audio DSP](#5-hybrid-anc-call-enc-and-audio-dsp)
6. [Bluetooth stack, IBRT TWS, BLE/GATT, and OTA](#6-bluetooth-stack-ibrt-tws-blegatt-and-ota)
7. [Hardware peripherals and Tonly factory ATS](#7-hardware-peripherals-and-tonly-factory-ats)

---

## 1. Container format and checksum

The OTA file is unencrypted:

- `0x000000..0x000004`: `0xffffffff` header marker.
- `0x000004..0x163050`: 19 concatenated `FORMAT_ALONE` LZMA1 chunks prefixed by a 4-byte big-endian compressed length (`props=0x5d`, `dict=0x4000000`, `uncomp_hdr=0xffffffffffffffff`). Chunks `0..17` unpack to `131,072` bytes each; chunk `18` unpacks to `18,012` bytes (`2,377,308` bytes total).
- `0x163050..0x16307e`: 46-byte ASCII trailer `CRC32_OF_IMAGE=0x4E9CC64B\nPRODUCT_ID=0x066C12\n`.
- Checksum formula: `zlib.crc32(ota[0x0:0x163061]) == 0x4E9CC64B` (IEEE-802.3 CRC32 over the compressed stream plus the 17-byte prefix `"CRC32_OF_IMAGE=0x"`). CRC32 establishes file integrity, not provenance or cryptographic authorization. A reported on-device verification path (`0x2c0904ee` / `0x2c13b434`) calls `crc32_ieee` (`0x2c1a35f4`, table `0x2c223504`) against the staging region at `0x28275000`.

<details>
<summary>All 19 LZMA chunks (file offsets, sizes, and unpacked CRC32)</summary>

| # | File offset | Comp (B) | Uncomp (B) | Unpacked CRC32 | # | File offset | Comp (B) | Uncomp (B) | Unpacked CRC32 |
|---:|---|---:|---:|---|---:|---|---:|---:|---|
| 0 | `0x000004` | 77,737 | 131,072 | `0xcc19d866` | 10 | `0x0c4471` | 82,257 | 131,072 | `0xe8ecb554` |
| 1 | `0x012fb1` | 78,877 | 131,072 | `0x4a6a18a1` | 11 | `0x0d85c6` | 85,884 | 131,072 | `0x62c774e9` |
| 2 | `0x0263d2` | 78,954 | 131,072 | `0xff476e4e` | 12 | `0x0ed546` | 81,224 | 131,072 | `0xfe52ce00` |
| 3 | `0x039840` | 80,951 | 131,072 | `0x63164a29` | 13 | `0x101292` | 90,544 | 131,072 | `0xf121239c` |
| 4 | `0x04d47b` | 73,884 | 131,072 | `0x17f0ab20` | 14 | `0x117446` | 78,203 | 131,072 | `0x7d9b3da1` |
| 5 | `0x05f51b` | 89,121 | 131,072 | `0xf61f975d` | 15 | `0x12a5c5` | 58,980 | 131,072 | `0xba416b6d` |
| 6 | `0x075140` | 70,674 | 131,072 | `0x20737ab5` | 16 | `0x138c2d` | 87,143 | 131,072 | `0x34f41ca9` |
| 7 | `0x086556` | 85,966 | 131,072 | `0x003cf19f` | 17 | `0x14e098` | 77,619 | 131,072 | `0x622d7cd9` |
| 8 | `0x09b528` | 83,576 | 131,072 | `0x0b3dc66f` | 18 | `0x160fcf` | 8,317 | 18,012 | `0x63af4f7d` |
| 9 | `0x0afba4` | 84,169 | 131,072 | `0xb309d4bc` | | | | | |

</details>

---

## 2. Boot flow, memory map, and overlays

### Main MCU and coprocessor boot

- **BES boot struct (`0x00..0x10`, XIP `0x2c018000`)**: `magic=0xffffffff` in OTA (`0xbe57ec1c` in staged flash, `0xbe57341d` in active flash as seen in the image tail `0x244654`), `flags=0x00000500`, `build_info=0x2825c4c8`.
- **Reset handler (`0x2c018010`)**:
  1. Branches to instruction-bus XIP (`0x0c018015`), configures early CMU/PMU (`0x2c01853c`: `[0x40000150]=0x3cff`), and sets `MSP=0x2015c000`, `MSPLIM=0x20159f00` (`8,448` B stack).
  2. Builds a 110-entry vector table at `0x200b0000` (copies the first 16 entries, fills the remaining 94 with a default handler, then sets `SCB->VTOR`), enables FPU (`CPACR |= 0xf00000`) and Usage/Bus/MemManage faults (`0x2c019eb0`).
  3. Initializes SRAM banks (`0x2c019e20`), relocates SRAM text/data and `.data` (`25,540` B), zeroes `.bss` (`514,768` B), runs C++ constructors (`0x0c1af21d`), and enters `main` (`0x2c094920`).
- **Coprocessor (`CP`, `0x2c0b34f4`)**: builds a separate 110-entry vector table at `0x20010000` in the same 16 + 94 pattern and sets its VTOR, loads `2,936` B into RAMX `0x20000000..0x20000b78` (`0x00200000` I-bus alias), `.data` to `0x200101b8..0x20010220`, and clears `.bss` to `0x20010300`.
- **Sensor hub (`sensor_hub_open`, `0x2c0b301c`)**: copies an embedded `209,252`-byte firmware (`0x2c1e0e10..0x2c213f74`) via a subimage loader with six explicit load records ([directory](firmware-map.md#sensor-hub-directory)) and sensor address bounds `0x202c0000..0x2036fff0` (`0x00540000` / `0x20300000` execution/data space); the bounds are not the byte count of a single copy and writes the reset vector to `0x20387ff0`.

### Unpacked image layout

| File offset | Flash XIP VA | Runtime VA | Size (B) | Region |
|---|---|---|---:|---|
| `0x000000..0x0020b0` | `0x2c018000..0x2c01a0b0` | XIP (`0x0c018000`) | 8,368 | Boot header, vectors, early init (`pmu_ntc` at `0x2c019d28`) |
| `0x0020b0..0x00b5a8` | `0x2c01a0b0..0x2c0235a8` | `0x200b0200..0x200b96f8` | 38,136 | MCU SRAM text/data (`norflash_calib` at `0x200b8914`) |
| `0x00b5a8..0x019b88` | `0x2c0235a8..0x2c031b88` | `0x200b9b20..0x200c8100` | 58,848 | MCU SRAM fast text/rodata |
| `0x019b88..0x01d0c8` | `0x2c031b88..0x2c0350c8` | `0x2015c000..0x2015f540` | 13,632 | Upper SRAM code/data (`> MSP`) |
| `0x01d0c8..0x01dc40` | `0x2c0350c8..0x2c035c40` | `0x20000000..0x20000b78` | 2,936 | CP RAMX base (`0x00200000` alias) |
| `0x01dc40..0x01dca8` | `0x2c035c40..0x2c035ca8` | `0x200101b8..0x20010220` | 104 | CP `.data` |
| `0x01dca8..0x05bc6c` | `0x2c035ca8..0x2c073c6c` | `0x20000b80` / `0x20010300` | 253,892 | Overlays `ovl[0..11]` text and data |
| `0x05bc6c..0x23e104` | `0x2c073c6c..0x2c256104` | XIP (`0x0c073c6c`) | 1,975,448 | Main `.text`, `.rodata`, and embedded `sensor_hub` (`0x1c8e10..0x1fbf74`) |
| `0x23e104..0x2444c8` | `0x2c256104..0x2c25c4c8` | `0x200c8180..0x200ce544` | 25,540 | Main `.data` (`.bss` `0x200ce544..0x2014c014`, `514,768` B) |
| `0x2444c8..0x24465c` | `0x2c25c4c8..0x2c25c65c` | Flash RO | 404 | Build ASCII metadata and BES tail (`0xbe57341d`) |

The sensor image has its own `RTX V5.5.1` string at unpacked `0x1e6e44`, plus `CHIP_SUBSYS=sensor_hub` and a build stamp of July 28, 2026 16:36:59. The main-image stamp is 16:38:59. Both carry the same `5dd27352-dirty` revision prefix.

### 4 MiB flash partition map (`FLASH_BASE=0x2c000000`, `FLASH_NC_BASE=0x28000000`)

| Flash range | Size | Purpose |
|---|---:|---|
| `0x000000..0x018000` | 96 KB | Bootloader |
| `0x018000..0x25c65c` | ~2.3 MiB | Bank A active firmware (`OTA_CODE_OFFSET=0x18000`) |
| `0x275000..0x3d807e` | ~1.4 MiB | Compressed OTA staging buffer (staging start `0x28275000`; end shown is this file’s end, not a partition limit) |
| `0x3de000..0x3e0000` | 8 KB | Tonly dual 4 KB factory/charge limit sectors (`0x283de000`, `0x283df000`) |
| `0x3e4000..0x3e6000` | 8 KB | `nv_record_extension` main and backup (`0x283e4000`, `0x283e5000`) |
| `0x3e6000..0x3fe000` | 96 KB | Audio section (`AUD_SEC_SIZE=0x18000` at `0x283e6000`) |
| `0x3ff000..0x400000` | 4 KB | Factory section (`FACT_SEC_SIZE=0x1000` at `0x283ff000`) |

The distance from staging start to NV start is `0x16f000`, but it includes the listed Tonly sectors at `0x3de000..0x3e0000`. Do not describe that entire span as reserved for staging. The present sample ends `0x5f82` bytes before the first listed Tonly sector; the true staging size limit was not independently established.

### Dynamic CP overlays (`hal_overlay_load` at `0x2c098908`)

`hal_overlay_load` copies `text` to `0x20000b80` (executed via RAMX `0x00200b80`, max `55,056` B) and `data` to `0x20010300` from four 13-entry little-endian pointer arrays starting at `0x2c1d9414` (208 B in total, exclusive end `0x2c1d94e4`). Slots `2, 3, 5, 7, 9, 10, 11` are 4-byte placeholders; slot `12` is zeroed.

| ID | Text flash (size) | Data flash (size) | Module | Key identifiers |
|---:|---|---|---|---|
| `0` | `0x2c035ca8` (`55,056` B) | `0x2c05a180` (`59,512` B) | Elevoc 3-MIC+VPU NN ENC | `mdl.elevoc.ns.xtm_vpu_4ch`, `TWS_3MIC_VPU-11M-ep199` |
| `1` | `0x2c0433b8` (`3,288` B) | `0x2c0689f8` (`632` B) | A2DP SBC CP decoder | `a2dp_audio_sbc_init`, `a2dp_cp_sbc_cp_decode` |
| `4` | `0x2c044098` (`4,256` B) | `0x2c068c78` (`680` B) | A2DP AAC-LC CP decoder | `a2dp_audio_aac_lc_init`, `aacDecoder_Open` |
| `6` | `0x2c04513c` (`51,016` B) | `0x2c068f24` (`38,308` B) | A2DP LHDC v3/v4 + LLAC decoder | `BES-LLAC-4.0.7_220722_124943`, `a2dp_cp_lhdc_cp_decode` |
| `8` | `0x2c051888` (`35,040` B) | `0x2c0724cc` (`6,036` B) | A2DP LHDC 5.0 decoder | `BES-LHDC-5.2.0_231221_115112`, `a2dp_cp_lhdcv5_cp_decode` |

---

## 3. RTOS, threads, memory pools, and IPC

- **Kernel**: CMSIS-RTOS2 `RTX V5.5.1`. The expanded [thread creation audit](rtos-threads.md) identifies 26 named static creation sites: 21 via the checked descriptor wrapper, 2 direct public API calls, 1 via a relocated SRAM veneer, and 2 internal kernel calls. The kernel configuration pointer resolves to `0x2c24ca14`; `0x2c25c158` is part of the initialized data, not `osRtxConfig`. Named creation sites are not a count of threads active at runtime.
- **Memory pools (`0x2c0ff338..0x2c0ff594`)**: `syspool` total budget `0x3d100` (`250,112` B), `app_media_mempool` (`0x200f9290..0x200fe290`, `20,480` B), dynamic slices for `app_capture_audio_mempool`, `app_anc_assist_mempool`, `app_anc_test_mempool`, `app_ai_if_mempool`, plus the Elevoc CP heap (`0x2c03ccd4`).
- **Inter-core IPC**:
  - **`MCU2CP`**: CMU mailbox IRQ registers `0x4000009c` (MCU `0x2c09504c`) and `0x40000098` (CP `0x2c035240`), driving `a2dp_cp` decoders and `elevoc_cp_accel`.
  - **`MCU2SENS`** (`0x2c099628`): MMIO buses `0x40005000`, `0x40006000`, `0x40060000` (Ch `0` RPC; Ch `1` `"SENS"` remote trace logs).
  - **`core_bridge` (`0x2c0f45f8` / `0x2c0f4784`)**: runs over `MCU2SENS` Ch `0` with 7 task handlers (`0x2c255f98`: `ping mcu`, `task cmd vad`, `task cmd ai`, `BTH_SENS_TASK_CMD_MCPP_RSP` / `_NO_RSP`) and 1 instant command (`0x011b` at `0x2c256078`).

---

## 4. Audio codecs and A2DP negotiation

See the [CP audio dispatcher and frame queues](cp-audio.md) for codec initialization, indirect decode callbacks and internal buffer ownership.

### A2DP sink capability table (`0x2c221ebc..0x2c221edf`)

| Codec | Flash VA (file offset) | SEP RAM | Role | Raw descriptor bytes | Limits and flags |
|---|---|---|---|---|---|
| SBC | `0x2c221ebc` (`0x209ebc`) | `0x2011e5b4` | `2` | `3f ff 02 27` | 44.1/48 kHz, all channel modes, 4–16 blocks, 4–8 subbands, bitpool 2–39 |
| LHDC 5.0 | `0x2c221ec0` (`0x209ec0`) | `0x2011e5c0` | `4` | `3a 05 00 00 35 4c 35 06 11 f7 80` | `0x053a/0x4c35`: 44.1/48/96/192 kHz (`0x35`), 16/24-bit (`0x06`), up to 1000 kbps (5 ms frames, `0x11`); `LLESS48K`, `LLESS96K`, `LLESS24BIT`, `LLESS_RAW`, `LL`, `META`, `JAS`, `AR` |
| LHDC v3/v4 | `0x2c221ecc` (`0x209ecc`) | `0x2011e5cc` | `5` | `3a 05 00 00 33 4c 3d c1 a1` | `0x053a/0x4c33`: static 44.1/48/96 kHz (`0x3d`), 16/24-bit, up to 900 kbps, `LL`, `LLAC` |
| AAC-LC | `0x2c221ed8` (`0x209ed8`) | `0x2011e5d8` | `3` | `80 01 8c 84 00 00` | MPEG-2 AAC-LC, 44.1/48 kHz, 1–2 ch, VBR, max `262144 bps` (~262 kbps) |

The highlighted descriptors do not include LDAC or aptX, and a case-insensitive ASCII search found neither name. That is not an exhaustive proof of code absence. For SBC, `0x3f & 0xf0 = 0x30` selects 44.1/48 kHz only. The AAC bytes decode as MPEG-2 AAC-LC, 44.1/48 kHz, mono/stereo, VBR and 262,144 bps. See [BlueZ codec definitions](https://github.com/bluez/bluez/blob/master/profiles/audio/a2dp-codecs.h).

### Dynamic SEP masking and `SetConfiguration`

- **Why live LHDCv3 masks `0x3d -> 0x3c`**: Init loop `0x2c14c026` tail-calls `btif_a2dp_change_codec_freq_capability(0xff, 1, 3)` (`0x2c165940`), writing `sep->flags = 3` (`[0x2011e5cc + 0x18]`). During `avdtp_getcap` (`0x2c16f330`), `a2dp_update_freq_capability` (`0x2c16d154`) clears bit 0 (`96 kHz`) at `0x2c16d1ba`, exposing `0x3c` (44.1/48 kHz) over the air while keeping `96 kHz` off.
- **Dynamic capability selectors**: `a2dp_select_lhdcv5_capability` (`0x2c16d88c`, template `0x2c222de0`) checks Hi-Res enable (`0x2c14bc71`) and calls a `return 0` stub (`0x2c17d010`) at `0x2c16d958`, keeping mode/frame selectors in `0..7` instead of `0xa0..0xa7`. `a2dp_select_lhdc_capability` (`0x2c16db14`) uses template `0x2c222df0`.
- **`SetConfiguration` parsers (`0x2c14c558`, event `0xd`)**: Store parsed fields via `0x2c14e750` (`+0x40` Boolean from the LL bit for LHDC v5, `+0x41` codec id, `+0x42` feature mask mirrored to `0x2011dfe8`, `+0x44` sample rate, `+0x49` bit depth, `+0x4b` channels).
  - SBC (`0x2c14cf70`) and AAC (`0x2c14d388`) configure 16-bit PCM (`[+0x49]=0x10`) and 1–2 channels.
  - LHDC v3/v4 (`0x2c14c1a8`) parses 44.1/48/96 kHz, 16/24-bit, and maps `LLAC` / `LHDCv4` / `LHDCv3` (`ovl[6]`, `0x324c` B decoder state, `200 x 512` B frames).
  - LHDC 5.0 (`0x2c14c2a0`) parses `byte6 & 0x35` (`44.1/48/96/192` kHz via `tbb`), `byte7 & 7` (`16/24/32-bit`), and packs `byte9` (`0x80` `LLESS48K`, `0x40` `LL`, `0x20` `LLESS24BIT`, `0x10` `LLESS96K`, `0x01/0x02/0x04` `AR/JAS/META`) plus `byte10[7]` (`0x08` `LLESS_RAW`) into `[dev + 0x42]`.

### LHDC v5 lossless

The flash capability descriptor carries lossless feature bits. The configuration parser recognizes the vendor/codec IDs `0x053a/0x4c35`, masks the rate field with `0x35`, and recognizes a 32-bit selector as well as 16/24-bit. The static descriptor’s `0x06` does not set the 32-bit capability bit. Parser recognition does not establish end-to-end playback.

**What the instructions show.** The [stock decoder wiring audit](lhdc-lossless.md) traces the advertised feature through the wrapper. It influences staging allocation, but does not choose another decoder. The registered callback reaches one fixed decode chain. All three identified calls to the workspace entry points pass zero in the fourth argument; its vendor-level meaning is not independently known. Context byte `+0x1c` controls post-decode PCM layout, not lossless. The previously noted inner error branch is not enough to identify a lossless frame format.

**Buffer sizes.** The loop at `0x2000129a..0x200012ba` makes *two* allocations per iteration: data and a 20-byte record. It uses 120 records for the 192 kHz case and 200 otherwise. The default data allocation is 626 B; in the flagged branches it can be 876 B at 48 kHz/16-bit or 1,314 B at 48/96 kHz/24-bit. At 200 records, these imply 129,200, 179,200, or 266,800 B of requested allocations before allocator overhead. The largest exceeds the cited 250,112 B pool budget if charged to that pool. That is a static memory bound, not an independently observed AVDTP Start failure. Capacity divided by 5 ms is not a measurement of stream bitrate.

**Transport.** The image contains `bf ee 4d fa db bd 7b 87` at unpacked `0x1c8b8c`. If interpreted as the basic LMP feature bitmap, the fourth byte `0xfa` sets bit 25 (2 Mb/s ACL EDR) and clears bit 26 (3 Mb/s ACL EDR). Four checked Thumb locations load 679; this establishes a static constant, not a universal MTU for every channel and mode. The numerically equal maximum 2-DH5 baseband payload and L2CAP receive MTU are different limits; L2CAP traffic can be fragmented at lower layers. In particular, 665 B of codec data assumes 14 B of media overhead and must be tied to a concrete packet layout. The full raw stereo PCM for 48 kHz/16-bit is 960 B per 5 ms, not 888 B; a compressed lossless frame's size depends on the encoder and signal. See the [Bluetooth LMP feature mapping](https://files.bluetooth.com/wp-content/uploads/dlm_uploads/2025/02/LMP.ICS.p39.pdf#page=19), [baseband packet table](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-61/out/en/br-edr-controller/baseband-specification.html) and [L2CAP specification](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v6.3/out/en/host/logical-link-control-and-adaptation-protocol-specification.html).

**Device observation.** The owner reports that they tested lossless and it did not work with `1.1.0.90`. The source configuration and trace are unavailable; the test does not identify the cause or establish what happens on other setups.

**What remains unverified.** Earlier notes reported live MTU 679, successful lossy playback around 1 Mb/s, failures of selected lossless vectors and bit-exact results against a reference decoder. No trace, input vectors, expected PCM or emulation harness were in the reviewed commit. Those observations should remain labeled as reported, not independently reproduced. A bit-exact comparison against another decoder, if reproduced, would not by itself establish equality with the source PCM. Confirm real use with normal playback traces that show the selected rate, bit depth, frame mode and payload sizes.

### HFP SCO, LE Audio, and Opus uplink

- **HFP SCO:** The [call audio path](call-audio.md) selects CVSD (8 kHz) or mSBC (16 kHz). The CVSD encoder starts at instruction address `0x0c100e54`; `0x0c1009e0` is inside the mSBC encoder and `0x2c1a7ec4` is a diagnostic-string pointer, not a function. In initialized data (`0x2c25be90` → `0x200cdf0c`), `cfg_lhdc_v3` is enabled (`+0xc`, bit 5), while `cfg_hfp_support_lc3_swb_en` is disabled (`+0xd`, bit 7). The local 32 kHz PCM path does not establish an LC3 call.
- **LE Audio**: `bt_callback_set_device_support_le_audio` (`0x2c157f2c`) reads an unpopulated slot `[0x2012c220 + 0x98]`; no active GAF/BAP audio path was demonstrated. The slot alone does not establish that such code was excluded at build time.
- **Opus voice recording**: the version string `"1.0.0.6"` is at `0x2c216208`; the former address points before it. The [verified recording path](voice-audio.md) feeds 16 kHz mono samples to no-header Opus and appends the encoded output to an internal FIFO. The traced recording configuration uses 640 bytes of PCM per call (320 samples, nominally 20 ms). This does not establish a working transport for each named voice assistant.

---

## 5. Hybrid ANC, call ENC, and audio DSP

### Hybrid adaptive ANC and `sensor_hub` FIR-LMS

- **[14 internal ANC configurations](xip-anc-mode-records.md#stored-rows-and-presence-mask)**: The table at `0x2c21dafc` contains 14 rows of seven 32-bit words. The copy and presence readers at `0x0c0f9988/0x0c0f99c8` use a 28-byte stride. Offsets +0, +4 and +`0x10` supply coefficient indices; +`0x18` supplies the class. The presence masks are 0 for row 0, 7 for row 1 and 6 for rows 2–13. A zero index is present; the absence marker is `0xff`. Rows 8 and 11 match byte for byte, as do rows 9 and 12. These fields do not establish a physical microphone assignment or 14 user-visible presets.
- **MCU `app_anc_assist` (`0x2c0f640c`)**: Runs at `16 kHz` (`120` samples / `7.5 ms`) or `32 kHz` (`240` samples / `7.5 ms`), dispatching a 32-bit module mask (`[0x200e7174]`).
- **`sensor_hub` FIR-LMS engine:** The later [DSP pass](sensor-dsp.md) distinguishes executable entries from the diagnostic strings. The create and process entries are `0x004c2f80` and `0x004c4560`; mode selection is `0x00549e84` and the CP-init wrapper is `0x0054a43c`. The constructor's checked rate constants are 16/32/48 kHz, with frame argument 240 for the verified caller. Diagnostics mention `Pz`, `Sz`, `W` and stability/backtracking. Control field and runtime interpretation remain provisional.
- **ANC assist routines (`0x2c0f7d38`, 16 kHz)**:
  - [Noise counter](main-anc-event-consumers.md) (`noise_adapt_anc`, code `0x0c0f7b4c`): when the word at result offset `+0x84` is nonzero, the callback multiplies the float at `+0x88` by 100 and truncates it to a signed integer before comparing with 149. Results above 149 increment the counter; the tenth hit from zero clears it. A result at or below 149 also clears it. A zero flag skips the update. The callback does not switch ANC modes on that tenth hit.
  - [Sensor event labels](sensor-event-state-labels.md): the indexed `NOISE_STATUS_*` table distinguishes five states (0–4); index 5 is the quantity marker. `ENV_NOISE_STATUS_*` uses a separate four-state table. The `INDOOR_ANC`, `OUTDOOR_ANC`, `TRANSPORT_ANC` and `PLANE_ANC` strings do not extend the five-state dispatch.
  - [Wind callback](main-anc-event-consumers.md) (`wd`, code `0x0c0f7c28`): result byte `+0xa4` equal to 1 requests that the assist worker clear the slot's bit. The request does not directly select an ANC listening mode. On `sensor_hub`, `wind_identify` at file `0x1f51e0` is a string; the [metric processor](sensor-wind-metric-smoothing.md) starts at `0x004ccfe0`. Offset `0x1f4774` is inside the separate creation routine.
  - Howling (`sensor_hub`): The routine at `0x004c9838` references the `event_detection_process` string at unpacked `0x1fab8c`, near FFT and tone-detection diagnostics describing `INVALID`, `NORMAL`, `HOWLING`, and `DUALPEAK`.
  - Leakage / ear-tip fit: the named `fir_anc_open_leak` callback (`0x0c0f7af0`) checks for ANC state but does not calculate an energy ratio. The `ff_energy / fb_energy` diagnostic is separate and its link to this callback is not established. `custom_leak_detect` (`0x0c0f7de0`) takes one scalar sample, `abs(res[0xac]) * 100000.0f`, every 25 eligible calls and averages ten such samples per block. The first status-2 report compares the truncated mean of slots 1 and 2 **strictly above** `39999` (`0x9c3f`). This is temporal decimation and averaging, not a ten-bin spectrum. See [hearing and ear scan](hearing-and-ear-scan.md) for the distinction from active ECD.
  - `pnc_adapt_anc` (`0x2c0f7d84`) and `kws` (`0x2c0f7c94`) + `near speech detection` (`sensor_hub`).

### Call ENC: 4-channel Elevoc VocPlus (`ovl[0]`)

- **Model identification.** The [CP0 provider](cp-model-map.md) for `mdl.elevoc.ns.xtm_vpu_4ch` returns a 56,064-byte package and a pointer to `TWS_3MIC_VPU-11M-ep199-UID_20251026_162619_4_4`. The MCU operation-registration diagnostic at `0x002b2c86` contains `ep119`, a different string. A label is not evidence that the model ran on a particular call.
- **Call setup.** The [RAM1 initializer](ram1-voice-dsp.md) uses 16 kHz, four logical near inputs, one far input and one output. It replaces the initial 16 ms / 256 samples with 15 ms / 240 samples per channel in the checked setup. The corresponding 512-point real transform has 257 independent bins. The stream keys do not by themselves prove the earlier mapping to physical TALK, FF, FB and VPU sensors.
- **Signal dependencies.** In the [voice routing graph](voice-module-registry.md), the [CP0 beamformer](cp0-voice-route-rows.md) has constructor `0x00205670` and process entry `0x00205730`. Noise suppression (`0x0020722c`) has eight input slots: all five incoming spectra and three beamformer results. This is not a simple serial path or proof that all modules are enabled.

### Dual-DAC hardware path, AEQ, EQ, and prompts

- **Playback routes.** [Main DAC setup](xip-playback-dac-rate-paths.md) starts at `0x0c09e208` and DAC2 setup at `0x0c09ecd8`. The old DAC2 address `0x2c09ed54` is the flash alias of an internal table load, not a function entry. The 18 playback-rate keys in the [rate table](xip-layout.md) at `0x2c1d96e0` (7,350 to 384,000 Hz) use three stored clocks (22.5792, 24 and 24.576 MHz). The checked A2DP setup selects device tag 2, the main DAC branch. Tag 3 selects the separate DAC2 branch. These are local paths, not negotiated Bluetooth rates or a count of physical drivers.
- **DC compensation.** The [offset loader](xip-playback-dc-compensation.md) (`codec_dac_dc_auto_load`) starts at `0x0c0fea80`; the old flash address `0x2c0feb40` is an internal call. The inclusive −49…49 check applies to four signed offset fields, not PCM samples or the separate playback gain calculation.
- **Oplus/Realme hearing and ear scan:** HD 2.6.5 initializes at `0x0c0933f4`, HC 2.6.5 at `0x0c0937f0`, and ECD 2.2.12 at `0x0c093d18`. The HC mapper accepts indices 0–11 despite a `[0,9]` diagnostic, and `Hear_Comp_Level` is a separate 0/1/2 state. The [signal-path audit](hearing-and-ear-scan.md) separates the tone-based hearing test, compensation, and active ear scan from leakage monitoring.
- **Spatial surround**: [the A2DP PCM audit](spatial-audio.md) puts the `stereo_surround_init` entry at XIP `0x0c0df258`. The previously cited flash address `0x2c0df3c0` is the second halfword of a `strd`, not an entry. The stock path has an internal enable route separate from the stubbed factory handlers; no head-tracking path was identified.
- **IIR EQ & DRC**: The [coefficient pass](eq-coefficients.md) verifies input records of 16 bytes, two generated buffers with 24-byte slots, the count cap of 40, and different type bounds in the hardware and diagnostic paths. Seven `ELE_IIR_EQ_*` names alone do not prove seven hardware types. The [gain and dynamics audit](audio-gain.md) follows the actual DRC callback and one Elevoc preset. It also recovers three distinct DAC gain tables, including the one selected by the four A2DP decoder layouts. The Elevoc preset is not evidence that the DRC is always enabled on music.
- **Prompts & tones**: TWS-synced prompts include an SBC path with wrapper entry `0x0c1aa71c`; `0x0c1aa722` is an instruction inside it. The [embedded SBC resource pass](prompt-assets.md) verifies five frame runs and 24 individually bounded 16 kHz resources. Separate Opus and tone-generation code is present, but the SBC catalogue does not identify which events use those paths.

---

## 6. Bluetooth stack, IBRT TWS, BLE/GATT, and OTA

### BES IBRT TWS and multipoint

- **Role switching**: `app_ibrt_if_customer_role_switch` (`0x0c11f5d4`) verifies TWS link (`0x0c1311d4`), profile-exchange idle (`0x0c12c05c`), and both buds in state `4` (worn) before executing `TWS_SWITCH_ROLE` (`0x8004`) / `TWS_ENHANCED_ROLE_SWITCH` (`0x8031`, 5 s timeout).
- **Multipoint:** Once the stock callback table is installed, its support callback returns true. The [audio focus audit](multipoint.md) shows that the A2DP request is guarded and queued, not a direct switch; the SCO entry starts at `0x0c11f7bc`. The 1,500-tick `APP_MULTIPOINT_TIMER` gates an extra timing allowance, not a fixed wait before switching. Its arm path requires configuration value 2; the recovered initialization writes 3.
- **A2DP buffering:** The [latency-factor path](a2dp-latency-factor.md) can temporarily raise staging thresholds and reset the factor through `APP_POST_CHOPPING_TIMER`. This callback is not evidence that a consumer low-latency toggle works.
- **Extended focus sync:** Seven records start at `0x2c21fce8` (`0xe101..0xe107`). The records name playback information, trigger time, active device and focus synchronization. The inspected `0xe106` receive callback only logs diagnostics; the `0xe107` receive callback immediately returns. A name in this table does not prove a state change.
- **TWS command table**: `100` packed 33-byte `app_tws_cmd_instance_t` entries across BES Core IBRT (`0x8001..0x8056`, `0x807a`), BES Core OTA (`0x8068..0x8075`), Customer/Oplus (`0x8101..0x8114`: QC, keyboard `0x8107`, personalized EQ `0x8108`, `IBRT_OTA_*` `0x8109..0x8111`, HearID `0x8112..0x8114`), GFPS (`0x823e..0x824b`), RSSI (`0x8315`), and AI (`0x8422..0x8423`), plus 8 `TWS_SYNC_USER_*` slots (`0x2c220724..0x2c220740`).

### BLE GATT services and companion protocol

These are static service definitions/identifiers, not a live service-discovery capture. Availability can depend on configuration or state.

| Service | Table VA | Primary UUID | Characteristics / role |
|---|---|---|---|
| GAP / GATT / BAS | `0x2c2216ec`, `0x2c22179c`, `0x2c221a40` | `0x1800`, `0x1801`, `0x180F` | Device name, appearance, service changed, battery level (`0x2A19`) |
| Oplus Companion #1 | `0x2c1d86bc` | `0000079c-d102-11e1-9b23-00025b00a5a5` | `0100079c-...` (Read + Notify) |
| Oplus Companion #2 | `0x2c1d8710` | `000008a4-0000-1000-8000-00805f9b34fb` | `00000001` (`QC DP RX Data`, W/WNR), `00000002` (`QC DP TX Data`, R/N), `00000003` (`QC DP RX OTA Data`, W/WNR) |
| Google Fast Pair | `0x2c22184c` | `0xFE2C` | `fe2c1233..fe2c123a` (Model ID, Key Pairing, Passkey, Account Key, FMDN Beacon Actions `fe2c1238`, FW Rev) |
| Google FMDN / Spot | `0x2c221484` | `15190001-12f4-c226-88ed-2ac5579f2a85` | `8e0c0001-...` (Write + Indicate, `SPOT_FIND_DEVICES_RING_TIMEOUT`) |
| BES OTA / TOTA / DataPath | `0x2c221948`, `0x2c2214c4`, `0x2c221534` | `66666666-...`, `86868686-...`, `01000100-...` | `77777777-...` (flash-write opcodes stubbed), `97979797-...`, Data Path RX/TX |
| Excelpoint Custom | `0x2c221a7c` | `65786365-6c70-6f69-6e74-2e636f820000` | `...0001..0004` |

- **Classic companion SDP (`0x2c1d8628`)**: `"oppointeraction"` (`0000079a-d102-11e1-9b23-00025b00a5a5`), **RFCOMM Channel 15 (`0x0f`)**.
- **Oplus 21-byte BLE popup/status frame (`0x0c090f38`)**: Sent in BLE advertising (`0xFF`) and GATT Read on `00000002` (`0x0c091634`). Bytes: `[0]=0xff`, `[1..2]=0x08 0xa4`, `[3..9]=12 6c 06 3f 00 03 98` (includes `PRODUCT_ID` `0x066C12` LE), `[10]=fp_flag`, `[11..16]=BD_ADDR`, `[17]=7-bit state` (wear/peer/active/lid), `[18..20]={bat_L, bat_R, bat_case}`.

### OTA state machine

The state machine below is a static reconstruction, not an installation test or a claim about the complete bootloader trust chain.

1. **Battery gate (`0x0c08f4a0`)**: Requires both L and R earbuds `> 19%` (`> 0x13`).
2. **Breakpoint sync (`0x810d` `IBRT_OTA_SYNC_BREAKPIONT`)**: Scans a 16×32-bit block bitmask at `0x200e05c0` (`32 KiB`/bit) and resumes at `0x200d5ccc`.
3. **Transfer & staging (`0x810a` `IBRT_OTA_UPDATE_SECTION`)**: Receives image over `QC DP RX OTA Data` (`0x00000003`) or RFCOMM Ch.15 into flash staging `0x00275000` (`0x28275000`). (BESOTA `66666666-...` flash-write opcodes are stubbed as `bx lr`).
4. **Validation (`0x810e` `IBRT_OTA_VALIDATION_DONE`)**: Writes bootinfo at `0x0c0907da` (`magic=0xbe57ec1c`, offset `0x00275000`, `0xaaaaaaaa`); `APP_OTA_CRC_CHECK_TIMER` (`0x0c08f5c5`) polls up to 20 ticks and emits `0x0305` (or `0x0308` via `0x8111` `IBRT_OTA_SYNC_OTA_FAIL`), followed by `0x8109` `IBRT_OTA_UPDATE_NOW` (`0x0c090b68`).

---

## 7. Hardware peripherals and Tonly factory ATS

### Sensors, power, case, and buses

- **Capacitive touch, slide, and wear:** The [capsensor pass](capsensor.md) traces seven measurement records, distinct gesture/wear inputs, case gating, and the normal app event paths. Sensor codes 23/24 reach put-on/take-off, while similarly named UI entries 21/22 are in a different namespace. The 5–8 calibration window is not a touch trigger threshold, and an `IRDEBUG` factory response does not establish whether an IR driver or sensor exists.
- **Gesture settings:** The [gesture lookup audit](gesture-settings.md) distinguishes default records, active contexts and direct volume events. The [call-gesture follow-up](call-gestures.md) resolves the separate context-2 handlers and distinguishes incoming, established and waiting-call routes.
- **Bone-conduction VPU (`VPU_TEST`)**: External I2C sensor on **I2C4 (`0x40062000`, `400 kHz`) at 7-bit address `0x18`** (`0x0c07f310..0x0c07f536`, regs `0x40, 0x41, 0x42, 0x45, 0x46`; self-test `0x42=0x9b, 0x40=0x27`, `50 ms`, reg `0x46` bit 4), paired with `16 kHz` audio capture stream 4 (`0x0c07c490`).
- **PMU, NTC thermal, and battery**: The [peripheral pass](peripherals.md) follows the two sampling paths, the 91-point step conversion, separate class/history output, and a distinct out-of-table value of 255. The surrounding platform analysis identifies separate NTC bias/GPADC setup (`pmu_ntc_monitor_init`, including `0x0c0a2584`), battery ADC channel 6 sample request (`0x0c0fc524`) and RF temperature compensation (`0x0c0a6318`); the [battery reporting pass](battery-reporting.md) traces the separate gauge and reporting path. The case LED behavior in the user guide is not confirmed by the earbud OTA.
- **Case input**: GPIO ID `0x51` is sampled after an interrupt. A fresh edge follows a 20-unit first delay and either 9 × 15 or 29 × 20 subsequent units, selected by the previous stable state, not the sampled level. The [peripheral pass](peripherals.md) traces the event queue, acceptance gate and IRQ rearm. The circuit's physical Hall/lid identity and measured timing were not verified.
- **NV flash & buses**: `nv_record_extension_*` (`0x0c140df0`) manages dual `4 KB` sectors (`0x283e4000`/`0x283e5000`, `2,924`-byte CRC32-protected payload). ISPI (`0x40009000`) routes PMU/GPADC/RF/CAPSENSOR (`SPI_SLAVE` is compiled out). Active I2C buses out of `I2C0..5`: **I2C4** (`0x18`, VPU) and **I2C5** (`0x40063000`, `400 kHz`, addr `0x1a`, 16-bit BE codec/analog block `0x0c0a2800..0x0c0a368c`).

### Tonly factory ATS dispatch table (`0x2c21c698..0x2c21d258`)

189 records of 16 bytes each (the address in the heading is the start of the final record) (`166` named commands + `23` binary-only opcodes `0x0030..0x00c4`, `0x080c`), gated by `0x0c0f1f8c` (`0x200e0498`, toggled by `ATS_IN`/`ATSOF`). Supports ASCII (`CMD[=ARG]`, `0x0c0f1750`) and binary frames (`tonly_module_ats_hex_parse` at `0x0c0f1950`: `[0]=0xbb/0xbc`, `[1]='C'/'S'`, `[2]=len`, `[3..4]=opcode`, payload, CRC-16/CCITT-FALSE `init=0xffff` poly `0x1021`).

- In this release build, `FINDE`, `OTAST`, `UINFO`, `LOGOFF` (`0x0c0f16c0..0x0c0f1718`), `IRDEBUG`/`CHTOU`/`CHEBLE` (`0x0c0f1280`), and ATS `SPATIALON`/`SPATIALOFF`/`LOWEQON`/`LOWEQOFF` (`0x0c0edc98..0x0c0edca6`) are stubbed; `GETSLIDE` (`0x0f0d`, `0x0c0e6544`) and `DLALGOOFF` (`0x0f08`, `0x0c0edb8c`) are active handlers.

<details>
<summary>Complete 189-entry ATS command map grouped by subsystem</summary>

| Subsystem | Commands (`opcode`) |
|---|---|
| **Mode / Flags / Boot** | `ATS_IN` (`0x0101`), `ATSOF` (`0x0102`), `GATSTE` (`0x0104`), `FLAGSET` (`0x0105`), `FLAGGET` (`0x0106`), `BTVER` (`0x0601`), `BOOTGET` (`0x0602`), `BMFLSET` (`0x0701`), `BMFLGET` (`0x0702`), `LOGON`/`LOGOFF`/`ASSERT` (`0x0000`) |
| **RF / DUT / BT / BLE** | `DUTIN` (`0x0201`), `CALIBRATEIN` (`0x0202`), `CALIBRATEOF` (`0x0203`), `TRIMG` (`0x0204`), `TRIMST` (`0x0205`), `NSIN` (`0x0206`), `DUTAUTOPOWOFF` (`0x0208`), `ADAPT` (`0x0000`), `BTMAC` (`0x0801`), `TWSMSET` (`0x0804`), `TWSMGET` (`0x0805`), `BLEMAC` (`0x0806`), `INPAIR` (`0x0807`), `INFPAIR` (`0x0808`), `SIDEGET` (`0x0809`), `SIDESET` (`0x080a`), `STOPPOWOFF` (`0x080b`), `TWSGE` (`0x0d02`), `ROLESW` (`0x0000`), `FHSYNC` (`0x0f01`), `POSSTA` (`0x0f02`), `CHEPOS` (`0x0f03`), `CHETOE` (`0x0f04`), `CHEBLE` (`0x0f05`), `CHKLIC` (`0x0f07`), `LHDCAUTH` (`0x0d13`), `FINDE` (`0x0000`) |
| **Power / Charge / NTC / Ship** | `CHLIMITSET` (`0x0703`), `CHLIMITGET` (`0x0704`), `CHCRTSET` (`0x0705`), `CHCRTGET` (`0x0706`), `POWOFF` (`0x0901`), `FACIN` (`0x0902`), `REBOOT` (`0x0903`), `BATTS` (`0x0904`), `LINKINFOCLE` (`0x0905`), `LINKINFOGET` (`0x0906`), `FACALL` (`0x0907`), `UPGSG` (`0x0908`), `SHIPMD` (`0x0909`), `ENTERCHTE` (`0x090a`), `NTCTEMP` (`0x090b`), `NOSHIPPOWOF` (`0x090c`/`0x0912`), `COMMONCHARGE` (`0x090d`), `DEFAULTCHARGE` (`0x090e`), `EXITCHTE` (`0x090f`) |
| **Touch / Slide / Wear / IR** | `TOUST` (`0x0a01`), `TOUCP` (`0x0a02`), `TOUCHSET` (`0x0a04`), `TOUTI` (`0x0a05`), `TOUTO` (`0x0a06`), `TOUSWSET` (`0x0a07`), `TOUBS` (`0x0a08`), `TOUGWP` (`0x0a09`), `TOUGTP` (`0x0a0a`), `TOUOFFSET` (`0x0a0b`), `TOUOFFGET` (`0x0a0c`), `NOWEARREAD` (`0x0a0d`), `TOU_GET_LEARN_OFFSET` (`0x0a0e`), `TOU_GET_RAWDATA` (`0x0a11`), `TOU_GET_CALDATA` (`0x0a12`), `TOU_OFFSET_TEST` (`0x0a13`), `TOU_DIFF_TEST` (`0x0a14`), `TOU_CLEAR_DATA` (`0x0a15`), `TOU_GET_CUR_OFFSET` (`0x0a16`), `TOU_GET_CAPACITANCE` (`0x0a17`), `TOU_GET_FACTORY_OFFSET` (`0x0a18`), `TOU_GET_BASELINE_OFFSET` (`0x0a19`), `TOU_GET_SDM_VALUE` (`0x0a1a`), `TOU_CUR_OFFSET_TEST` (`0x0a1b`), `TOU_SET_GOLD_DIFF` (`0x0a1c`), `TOU_GET_GOLD_DIFF` (`0x0a1d`), `TOU_OFFSET_TEST_TWICE` (`0x0a1e`), `IRDEBUG` (`0x0e0e`), `CHTOU` (`0x0e0f`), `GETSLIDE` (`0x0f0d`), `GETKEYSTATE` (`0x0f0f`), `BTNINFL`/`BTNINFR`/`BTNSETL`/`BTNSETR`/`THSET`/`THGET` (`0x0000`) |
| **Audio / ANC / VPU / EQ** | `HFPVOLS` (`0x0503`), `HFPVOLG` (`0x0504`), `A2DPVOLS` (`0x0505`), `A2DPVOLG` (`0x0506`), `LOCALVOLS` (`0x0507`), `LOCALVOLG` (`0x0508`), `SET_MICST` (`0x0b01`), `SET_HFMICST` (`0x0b02`), `VPU_TEST` (`0x0b03`), `ANCSW` (`0x0c01`), `ENCCTRL` (`0x0c02`), `ENCSW` (`0x0c03`), `ENCQY` (`0x0c04`), `ANCST` (`0x0c05`), `ENCST` (`0x0c06`), `CHINH` (`0x0c07`), `OUTBOX` (`0x0c09`), `ENCAUTH` (`0x0c0a`), `TLANCST` (`0x0c0b`), `TLANCSETMG` (`0x0c0c`), `TLANCGETMG` (`0x0c0d`), `TLANCSETGAIN` (`0x0c0e`), `TLANCGETGAIN` (`0x0c0f`), `FIRCHOOSE` (`0x0c11`), `FIRSWITCH` (`0x0c12`), `EQCALIBWRITE` (`0x0e01`), `EQCALIBREAD` (`0x0e02`), `EQCALIBCLEAR` (`0x0e03`), `EQBAPASS` (`0x0e04`), `EQBAPASSKG` (`0x0e05`), `SETAUD` (`0x0f06`), `DLALGOOFF` (`0x0f08`), `SPATIALON` (`0x0f09`), `SPATIALOFF` (`0x0f0a`), `LOWEQON` (`0x0f0b`), `LOWEQOFF` (`0x0f0c`), `ANC01`/`ANC02`/`EQISET`/`EQIGET`/`EQSET`/`HEARCAL` (`0x0000`) |
| **Case / Lid / Hall** | `INBOXSTATE` (`0x0d14`), `OPENBOX` (`0x0d15`), `GETBOXLID` (`0x0d16`), `BOXINGET` (`0x0d19`), `GETBOXSTATE` (`0x0f0e`), `BOXVOL` (`0x0000`) |
| **Device Info / OTA** | `BLENAME` (`0x0d00`), `STATE` (`0x0d01`), `DEVSNG` (`0x0d03`), `COLSET` (`0x0d04`), `COLGET` (`0x0d05`), `DEVSNS` (`0x0d06`), `DEVNAMEG` (`0x0d07`), `MOIDSET` (`0x0d08`), `MOIDGET` (`0x0d09`), `PROMPTINFO` (`0x0d0a`), `LINKINFO` (`0x0d0b`), `GBDDATE` (`0x0d0d`), `TOWSET` (`0x0d0e`), `TOWGET` (`0x0d0f`), `Model`/`DEVINF`/`DEVIFL`/`DEVIFR`/`UINFO`/`EARFUN`/`OTAST` (`0x0000`) |
| **Binary-only opcodes** | `0x0030`..`0x0038`, `0x003c`, `0x003f`, `0x0040`, `0x0048`, `0x004d`, `0x004f`, `0x0050`, `0x0054`..`0x0056`, `0x007a`, `0x0095`, `0x00c3`, `0x00c4`, `0x080c` |

</details>

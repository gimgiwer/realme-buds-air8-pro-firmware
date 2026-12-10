# realme Buds Air 8 Pro firmware

Stock OTA binary captured from Realme Link (`com.realme.link`) on Android during an update.

For the full reverse-engineering breakdown (boot flow, memory map, dynamic overlays, RTOS/IPC, A2DP/LHDCv5 lossless code path, ANC/ENC DSP, BLE/GATT/OTA, hardware buses, and Tonly ATS commands), see [FIRMWARE_ANALYSIS.md](./FIRMWARE_ANALYSIS.md).

## File metadata

- Filename: `realme Buds Air8 Pro&643&1.1.0.90.bin`
- Version: `1.1.0.90`
- Compressed size: `1454206` bytes
- Unpacked size: `2377308` bytes (19 LZMA chunks)
- MD5: `0391f6cc6d41cc6d1f21a5c75cca9e7a`
- SHA256: `9baddb14dbb6ac945d0191bf41d907a1610528c2357f7919884ed68898a6b61f`
- Trailer at offset `0x163050`:
  - `CRC32_OF_IMAGE=0x4E9CC64B`
  - `PRODUCT_ID=0x066C12`

## Container format

The image is not encrypted. It starts with `0xFFFFFFFF`, followed by 19 raw `FORMAT_ALONE` LZMA chunks prefixed with a 4-byte big-endian compressed length (`128 KiB` per full chunk), and ends with the ASCII trailer at `0x163050`.

```python
import lzma, struct
from pathlib import Path

data = Path("realme Buds Air8 Pro&643&1.1.0.90.bin").read_bytes()
end = data.rfind(b"CRC32_OF_IMAGE=")
pos, chunks = 4, []
while pos < end:
    size = struct.unpack(">I", data[pos:pos + 4])[0]
    pos += 4
    chunks.append(lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(data[pos:pos + size]))
    pos += size

Path("unpacked.bin").write_bytes(b"".join(chunks))
```

## Platform and build

- SoC: Bestechnic `best1502p` (BES2700iBP series, ARMv8-M Thumb-2 with `MSPLIM` and FPU, coprocessor `CP`, sensor hub `MCU2SENS`, dual DAC path `hal_codec_dac2_setup_stream`)
- Bluetooth manufacturer ID: `688` (`0x02B0`, Bestechnic)
- RTOS: Keil `RTX V5.5.1` (`KERNEL=RTX5`)
- Project / ODM: `Realme Bach`, built by Tonly (`tonly_anc_*`, `tonly_module_ats_hex_parse`)
- Build info: `SW_VER=1.1.0.90`, `BUILD_DATE=Jul 28 2026 16:38:59`, `REV_INFO=5dd27352-dirty:best1502p`

## Audio codecs

A2DP sink capability descriptors sit at unpacked offset `0x209ebc`. No LDAC or aptX decoders exist in this build.

| Codec | Offset | Raw capability bytes | Limits and flags |
| --- | --- | --- | --- |
| LHDC 5.0 (`0x4C35`) | `0x209ec0` | `3a 05 00 00 35 4c 35 06 11 f7 80` | `44.1 / 48 / 96 / 192 kHz`, `16 / 24-bit`, up to `1000 kbps` (`5 ms` frames); `LLESS48K`, `LLESS96K`, `LLESS24BIT`, `LLESS_RAW`, `LL`, `META`, `JAS`, `AR` |
| LHDC v3/v4 (`0x4C33`) | `0x209ecc` | `3a 05 00 00 33 4c 3d c1 a1` | `44.1 / 48 / 96 kHz`, `16 / 24-bit`, up to `900 kbps`; `LL`, `LLAC` (`BES-LLAC-4.0.7`) |
| AAC-LC | `0x209ed8` | `80 01 8c 84 00 00` | `44.1 / 48 kHz`, mono/stereo, VBR, max `262144 bps` (~`262 kbps`) |
| SBC | `0x209ebc` | `3f ff 02 27` | `44.1 / 48 kHz`, bitpool `2–39` (~`250 kbps` Joint Stereo) |

- **LHDC 5.0 lossless limits**: The sink SEP advertises `LLESS*` flags, but firmware `1.1.0.90` disables `EDR 3 Mbps` (`0x1c8b8c`), caps `L2CAP MTU` at `679` (`2-DH5`, `665` B usable payload), overflows `syspool` (`266,800 > 250,112` B) in `24-bit` lossless mode, and ships a lossy-only `ovl[8]` binary (`BES-LHDC-5.2.0_231221_115112`) with the lossless range decoder compiled out. Practical ceiling is `1000 kbps` lossy (`24-bit / 48 kHz`); see [FIRMWARE_ANALYSIS.md](./FIRMWARE_ANALYSIS.md).
- HFP / SCO calls: CVSD (8 kHz), mSBC (16 kHz), plus an LC3 SWB hook (`bt_callback_cfg_hfp_support_lc3_swb_en`). No full LE Audio (`GAF`/`BAP`) stack is compiled in.
- Voice assistant uplink: Opus encoder (`opus_encoder_run_no_head`) over BLE/SPP (`GSOUND`, `AMA`, `BIXBY`, `BAIDU`, `TENCENT`, `ALI`, `BES`).

## ANC and call ENC

- Hybrid adaptive ANC runs real-time FIR-LMS filters on the coprocessor (`voice_assist_anc_ff_fir_lms_process`, `FIRCHOOSE`, `FIRSWITCH`, `TLANCSETGAIN`) using feedforward (`FF`) and feedback (`FB`) microphones.
- ANC assist routines handle ambient noise adaptation (`voice_assist_noise_adapt_anc_process`), wind detection (`voice_assist_wd_process`), howling detection (`HOWLING_STATUS_INVALID`), and ear-tip leakage testing (`voice_assist_custom_leak_detect_peocess`).
- Call noise suppression uses the 4-channel Elevoc VocPlus neural network (`TWS_3MIC_VPU-11M-ep199`, `mdl.elevoc.ns.xtm_vpu_4ch`) on `CP` with `FF`, `FB`, `TALK`, and bone-conduction `VPU` inputs.

## Sound, sensors, and connectivity

- Spatial audio: fixed stereo surround (`stereo_surround_init`, `SPATIALON`/`SPATIALOFF`), with no IMU or gyroscope head-tracking driver.
- Personalized sound: Oplus/Realme AEQ modules — Hearing Detection (`OPLUS_REALME_HD_V2.6.5`), Hearing Compensation (`OPLUS_REALME_HC_V2.6.5`, levels `0-9`), and Ear Canal Detection (`OPLUS_REALME_AEQ_V2.2.12`), synced via `APP_IBRT_HEARID_EAR_SCAN_START`.
- EQ and dynamics: multi-band parametric IIR EQ (`PEAK`, `LOWSHELF`, `HIGHSHELF`, `BANDPASS`, `LOWPASS`, `HIGHPASS`, `NOTCH`), DRC (`compress_thresh`, `expand_thresh`), and bass toggle (`LOWEQON`/`LOWEQOFF`).
- Sensors and controls: BES capacitive sensor (`CAPSENSOR`) for touch (`TOUCHSET`), volume slide (`GETSLIDE`), and in-ear wear detection (`WEAR_UP`/`WEAR_DOWN`); NTC thermal monitoring (`NTCTEMP`); case lid and voltage telemetry (`INBOXSTATE`, `OPENBOX`, `GETBOXLID`, `BOXVOL`).
- Connectivity: BES IBRT TWS with role switching (`ROLESW`), dual-device multipoint (`bt_callback_is_support_multipoint_ibrt`), low-latency mode (`SET_LATENCYFACTOR`), Google Fast Pair (`GFPS`), and Find My Buds (`FINDE`).

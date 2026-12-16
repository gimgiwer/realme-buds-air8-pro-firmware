# Embedded SBC audio resources

English | [Русский](prompt-assets.ru.md) · [Firmware analysis](firmware-analysis.md)

A read-only scan of the unpacked `1.1.0.90` image found five contiguous runs of four or more well-formed SBC frames. For each frame the verifier checks the format byte, bitpool bounds, calculated frame size, and the SBC header/joint-stereo/scale-factor CRC-8. Repeated CRC-valid frames are much stronger evidence than a sync byte alone. This is the SBC **header and scale-factor** CRC, not validation of all audio payload bits. The parsing rules follow the [Bluetooth A2DP SBC specification](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/a2dp_v1-4-1_1752513648/A2DP_v1.4.1/out/en/index-en.html).

| Unpacked range (end exclusive) | Frames | Sample rate | Duration |
| --- | ---: | ---: | ---: |
| `0x1adbcc..0x1c0168` | 874 | 32 kHz | 3.496 s |
| `0x20bd54..0x20c564` | 24 | 16 kHz | 0.192 s |
| `0x20c570..0x21ed20` | 1,338 | 16 kHz | 10.704 s |
| `0x21ef00..0x232a54` | 1,470 | 16 kHz | 11.760 s |
| `0x232a64..0x234954` | 180 | 16 kHz | 1.440 s |

All five use mono, 16 blocks and 8 subbands. The scan found **3,886 frames and 241,568 encoded bytes** (27.592 seconds in total). The run boundaries are storage boundaries; one contiguous 16 kHz run can contain more than one resource. The scanned audio samples are not the wireless A2DP codec advertised to music sources. Duration does not show how often a clip is played.

Independent FFmpeg checks also decoded all five runs to a null sink with error checking enabled; FFprobe reported mono at the rates shown. No audio was played.

See also: [Voice prompt queue](prompt-queue.md).

See also: [Voice prompt source records](xip-prompt-source-records.md).

## Two proven data references

- At XIP `0x0c078164`, a short accessor returns the words in its literal pool `0x2c078170/0x2c078174`: flash pointer `0x2c1c5bcc` and length `0x1259c` (75,164 bytes). These match the complete 32 kHz run. The accessor alone does not establish a product event or spoken language.
- The prompt path loads a pointer to a table at XIP `0x0c1abc70` (literal `0x2c1abe9c`), then stores it to its state. The preceding branch checks `r6 == 0x16`. Between unpacked `0x21ed20` and the next SBC data at `0x21ef00` there are 60 eight-byte records, laid out as a flash pointer and an encoded byte count. Exactly 24 have nonzero lengths, totaling 166,404 bytes and 3,012 frames; every such span is a distinct, integrally framed 16 kHz resource. This maps many individual assets without inferring the ID-to-event mapping or claiming that all stored clips use this table. Zero-length slots are not evidence of playable files.

The prompt code's SBC wrapper has its prologue at `0x0c1aa71c`. The occasionally cited `0x0c1aa722` is the first literal load *inside* the function.

## Reproduce

```sh
python3 analysis/verify_prompt_assets.py unpacked.bin
```

This checks the known image SHA-256, CRC-valid runs, standalone bank pointer and length, and the catalogue spans. It prints assets by physical record index without exporting them. The firmware does not execute.

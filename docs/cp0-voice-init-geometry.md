# CP0 voice setup: frame geometry and the four local input tags

English | [Русский](cp0-voice-init-geometry.ru.md) · [RAM1 call format](ram1-voice-dsp.md) · [XIP graph boundary](xip-voice-graph-interface.md) · [Frame dispatch](cp0-voice-frame-dispatch.md) · [Two-hop STFT replay](cp0-voice-stft-two-hop-replay.md)

Three local operations agree on the ordinary call geometry in stock 1.1.0.90: RAM1 writes the sample count, the CP0 setup method checks it, and XIP uses it as the hop before choosing a transform size. This establishes local buffer and sample accounting, not an active capture configuration, Bluetooth rate or measured delay.

## Stored defaults and the checked setup

The working-format pointer `0x200cc5b8` resolves to the initial record at file offset `0x24253c`. Within that record, `+0x0c` is the rate, `+0x10` the sample-count halfword and `+0x12` the format halfword. Bytes `+0x14` through `+0x17` hold the near, separate reference and output counts, then frame duration. In the initial record the values are 16,000 Hz, 256 samples, format `0x0200`, channels 4/1/1 and duration 16 ms. The nominal call setup overwrites the duration with 15 ms and the count with 240; it does not change the stored one-reference/one-output counts.

At `0x002b2cca..0x002b2ce2`, RAM1 calculates the new count using a 32-bit product followed by unsigned wide multiply and the equivalent of a right shift by 38. The CP0 setup entry `0x0020771c` independently checks the rate, format and first count at `0x0020773a..0x00207758`. Along the admitted local path it checks the reference and output counts and duration 15 or 16 at `0x002077a2..0x002077ba`, then recomputes the count at `0x002077be..0x002077ca`. The CP0 constant `0x10624dd3` is read from file offset `0x024a34` and matches the RAM1 load at file offset `0x004cbc`. On the four shown geometries this gives the same integer as `floor(rate_hz * duration_ms / 1000)`.

```c
uint32_t product = rate_hz * duration_ms;
uint16_t hop = (uint16_t)(((uint64_t)product * 0x10624dd3) >> 38);
// Four ordinary geometries in the table below.
int transform_length = (hop == 120 || hop == 128) ? 256 : 512;
```

The CP0 setup call at `0x00207800` preserves the working-format pointer as the first field passed through `0x0020796c..0x00207986` and veneer `0x0020e150` to XIP. At `0x0c107cb6` XIP reads the same sample-count halfword. Its branches at `0x0c107e8a` and `0x0c107e9c` choose the transform length for the four geometries, which is stored at context `+0x4e`; the unpadded hop is stored separately at `+0x4c`. The [per-frame callback](cp0-voice-frame-dispatch.md) checks the saved hop, not the padded transform length.

| Local rate, Hz | Frame, ms | Hop samples | 2-hop window | FFT words | Zero tail in analysis |
|---:|---:|---:|---:|---:|---:|
| 8,000 | 15 | 120 | 240 | 256 | 16 |
| 8,000 | 16 | 128 | 256 | 256 | 0 |
| 16,000 | 15 | 240 | 480 | 512 | 32 |
| 16,000 | 16 | 256 | 512 | 512 | 0 |

These are compiled local geometries, not four observed modes. The separate rate of the Bluetooth call codec is outside this calculation.

## Stored input order and graph boundary

The format record's `+0x18` points to `0x2c21e5e0`. The constructor reads four halfwords at `0x0020775e`, `0x00207770`, `0x00207780` and `0x0020787e` on the stock path. In memory they are `0x0001, 0x0002, 0x0000, 0x0101`. The checks use them as local input tags and do not rewrite the order. The stock last tag sets the check bit at `0x0020789e` and reaches the count checks.

These four tags match the first four stream keys, in order, of the [independently verified XIP ingress table](xip-voice-graph-interface.md). Its fifth key is the separate reference position `0x0200`. That key is not a fifth halfword of the near array here. The XIP graph's single result key `0x1400` uses internal float format `0x0403`; this is not the PCM input format `0x0200`. The join identifies logical values, not microphones, pins or acoustic sources.

## Checked file spans

| Half-open unpacked span | Evidence |
|---|---|
| `[0x024a34,0x024a38)` | CP0 scale word loaded before the wide multiplication. |
| `[0x024a3c,0x024a40)` | Dispatch-table pointer `0x200cce04` loaded for the local setup record. |
| `[0x2065e0,0x2065e8)` | Exactly four near tags reached from the existing initial format record. |

This adds **16 data bytes** and no roots. The checker verifies the pinned image and compares the arithmetic for the four rows on the host. It does not execute the firmware.

### Reproduce

```sh
python3 -B analysis/verify_cp0_voice_init_geometry.py unpacked.bin
```

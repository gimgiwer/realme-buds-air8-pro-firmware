# Capacitive sensor: flash defaults for gestures and wear

English | [Русский](capsensor-state-init.ru.md) · [Capacitive sensing](capsensor.md) · [Working state](init-peripheral-tail.md)

Twelve half-open spans identify **65 bytes** of flash data read by the normal capacitive sensor thread in **1.1.0.90**. These sources seed or parameterize the same gesture and wear paths as the nearby initialized RAM state. They are not measurements. File ranges are unpacked offsets; Thumb code addresses and flash pointers are shown in their execution and data aliases. The checked source records start at `0x2c21f4d0` and `0x2c21f4f0`.

| File range | Type and stored value | Checked consumer |
| --- | --- | --- |
| `0x2074d0..0x2074d8` | Two signed words: −5,000, −3,500 | Gesture candidate comparisons load them at `0x0c10d534` and `0x0c10d5ec`. The branch at `0x0c10d898` can first multiply the first threshold by about 0.7. |
| `0x2074d8..0x2074db` | Three slot bytes: 6, 3, 2 | Startup at `0x0c10d004` copies exactly two bytes and then one into `0x20102f64`. |
| `0x2074e0..0x2074e8` | Four unsigned halfwords: 400 each | The candidate branches compare their elapsed operands with these four separate fields at `0x0c10d95e`, `0x0c10db0c`, `0x0c10d9e8`, and `0x0c10d8d2`. |
| `0x2074ec..0x2074ee` | Unsigned halfword: 20,000 | The baseline branch at `0x0c10d15a..0x0c10d176` compares the stored limit with a counter difference times the working elapsed scale. |
| `0x2074f0..0x2074f4` | Four slot bytes: 4, 0, 5, 1 | Startup at `0x0c10bb70` swaps the two halfwords as it copies the four bytes to `0x200cd9c8`, giving 5, 1, 4, 0. |
| `0x2074f4..0x207508` | Five words: 5,000, 3,000, 3,800, 2,500, 5,500 | The wear worker loads the first four into working fields at `0x0c10bec0..0x0c10bed8`. The fifth is the absolute-sum limit read at `0x0c10c9cc`. |
| `0x207508..0x207509` | Byte: 12 | Low-sum counter limit, read at `0x0c10c9e6`. |
| `0x20750a..0x20750b` | Byte: 12 | Separate counter limit, read at `0x0c10c99a` with the counter increment at `0x0c10c9a0`. |
| `0x20750c..0x207510` | Signed halfwords: 3,000 and 1,800 | Read at `0x0c10cb3e` and `0x0c10cb80` on difference-comparison paths before smoothing. |
| `0x207510..0x207518` | Two words: 200,000 each | Read separately at `0x0c10c538` and `0x0c10c54a` and compared with two differences from working references. |
| `0x20751a..0x20751c` | Signed halfword: 200 | Converted to float at `0x0c10ce8e` and passed to the two-history comparison at `0x0c10ce92`, with six samples requested. |
| `0x20751c..0x207520` | Two signed halfwords: 30 each | Compared to separate counter increments. The read at `0x0c10c6d4` governs a halfword counter; the read at `0x0c10c850` governs a word counter. |

The low-sum branch uses a **strictly below** comparison with 5,500, increments the selected counter, and can write wear code **24** at `0x0c10c9fc` once the count reaches 12. The second count of 12 is not the same counter. These are digital comparisons and visit counts, not measured durations, sensitivity scales, or named user settings. Neither slot order identifies physical electrodes.

The original RAM initializer gap `0x24396f..0x2439d0` remains unchanged. The verified lane arrays use seven elements, not the neighboring eighth byte. The new ranges are the flash sources reached by the same nominal worker, not a reconstruction of other bytes in that RAM gap.

Reproduce with `python3 -B analysis/verify_capsensor_state_init.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_capsensor_state_init.py) verifies the sample digest, spans, field widths and instruction anchors without executing firmware.
See also: [Capsensor baseline and state tracking](capsensor-baseline-math.md).

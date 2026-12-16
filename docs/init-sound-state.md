# Initialized DAC volume, ANC and playback EQ state

English | [Русский](init-sound-state.ru.md) · [Initialized data map](init-data-map.md) · [Audio gain](audio-gain.md) · [EQ installation](eq-installation.md)

Five exact spans add **38 bytes** of initialized main sound state in the **1.1.0.90** unpacked image. File intervals are half-open; convert with `file = 0x23e104 + (RAM − 0x200c8180)`. These fields are image defaults, not audio measurements or RAM readbacks.

| File span | RAM start | Stored state |
| --- | --- | --- |
| `0x23ed24..0x23ed2c` | `0x200c8da0` | Two words: DAC volume-table length 18 and pointer `0x2c255cb8`. |
| `0x23eea0..0x23eea4` | `0x200c8f1c` | 32-bit hardware IIR branch flags, initially 3. |
| `0x23eeac..0x23eebc` | `0x200c8f28` | Four 32-bit ANC first-word overrides, all initially `0x0000ffff` (keep copied word). |
| `0x23eebc..0x23eec4` | `0x200c8f38` | Two independent ANC preparation scales, both float32 1.0. |
| `0x23eec4..0x23eec6` | `0x200c8f40` | Two byte-sized playback EQ staging limits, both initially 20 records. |

See also: [Capsensor state initializers](capsensor-state-init.md).

See also: [Local audio control initializers](init-local-audio-controls.md).

## Distinct volume pointer, IIR flags, and playback lane budgets

- **DAC volume descriptor.** The stored pair is already cited in the [volume analysis](audio-gain.md). The setter at `0x0c097530` writes both fields on either branch: it stores a supplied pointer and length, or restores the 18-entry default on a null pointer. The getter at `0x0c09755c` loads both words, reads a signed byte by index, and uses the last byte for an out-of-range unsigned index on the normal nonempty-table path. The pair is not an immutable table choice.
- **IIR branch flags.** The normal playback caller supplies 3 at `0x0c1a3a68`; the setter at `0x0c0ae25c` sets or clears bits 0 and 1 independently, then calls the preparation path `0x0c0adfec`, which tests the two stored bits separately. This word is not the previously documented playback EQ lane mask at `0x200c8f44`, even though both start at 3.
- **Playback staging limits.** The apply branches at `0x0c0b2854..0x0c0b285c` and `0x0c0b283e..0x0c0b2846` read the two bytes as the third argument to `0x0c0b2618`. That helper compares the source header count with the limit, truncates excess records, and fills unused slots with identity records. The inactive, single-lane branch at `0x0c0b2b0e..0x0c0b2b1c` can write 40 to the first limit. The defaults are staging budgets, not a claim of 20 user-adjustable bands per lane or a fixed hardware limit.

## ANC preparation can keep a copied word or replace it

The ordinary coefficient load at `0x0c0b0be4` copies 340 bytes per selected internal group. After each copy it reads a separate initialized word and overrides the **first** word of the copied record only if the value is not `0x0000ffff`. Thus the stored default means keep that first word, not apply a gain of 65,535. Group numbering below follows the input mask, not a physical channel map. See [the four-group coefficient load](xip-audio-tail.md).

| Group mask | Override initializer | Load and conditional replacement |
| ---: | --- | --- |
| 1 | `0x200c8f2c` | `0x0c0b0c92..0x0c0b0c9a` |
| 2 | `0x200c8f28` | `0x0c0b0dcc..0x0c0b0dd6` |
| 4 | `0x200c8f34` | `0x0c0b0cc2..0x0c0b0cca` |
| 8 | `0x200c8f30` | `0x0c0b0cfc..0x0c0b0d04` |

The first scale is read at `0x0c0b2030..0x0c0b203e` to multiply an already prepared ANC gain operand before conversion back to a word. The second is read at `0x0c0b23a0` and `0x0c0b23e8` while preparing indexed coefficients; it multiplies the product of the other local terms. They are distinct destinations, not one global PCM volume factor or evidence that ANC was active.

No new marks are assigned inside the original `0x23e6d4..0x23ec2a` interval. In the inspected hearing EQ branches, the repair loops at `0x0c08e9e0..0x0c08ea0e` and `0x0c08ea7a..0x0c08eaa6` walk six 16-byte steps over the previously typed records. That does not assign the surrounding zero runs to those records. Unrelated later state in the original interval is outside this sound-only pass.

Reproduce with `python3 -B analysis/verify_init_sound_state.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_init_sound_state.py) verifies the image hash, initial fields and read-only instruction evidence without executing firmware.

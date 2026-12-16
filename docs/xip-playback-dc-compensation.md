# Main XIP: DAC DC checks and playback headroom

English | [Русский](xip-playback-dc-compensation.ru.md) · [Initialized rows](init-local-audio-controls.md#dac-dc-compensation-is-conditional) · [Codec gain routes](xip-codec-hal-labels.md)

Firmware **1.1.0.90** has a four-field range check in the DC loader and a separate two-offset arithmetic path for playback. **±49** belongs to the loader check. It is not the sample range of either DAC, a headroom limit, or a measured device value. This pass uses the stock image and synthetic arithmetic only.

## Correct loader entry and exact check

The direct call at `0x0c0fd5f6` enters `0x0c0fea80` (flash data-view address `0x2c0fea80`). The formerly cited `0x2c0feb40` corresponds to the internal call at `0x0c0feb40`, not the routine entry. The name `codec_dac_dc_auto_load` comes from the NUL-terminated diagnostic string loaded at `0x0c0feb9a`; the entrance is established separately by the direct call and its prologue.

The first check block at `0x0c0feab8..0x0c0feaf6` reads four signed halfwords from byte offsets **+1, +3, +6 and +8** of its local working record. It computes each absolute value, makes the unsigned comparison with 49, and branches away on `>`; equality passes the magnitude test. A second block at `0x0c0feb56..0x0c0feb94` checks the same four offsets and the same inclusive bound. Other status tests follow the magnitude checks, so magnitude acceptance alone is not entire-routine success. This identifies the check, not how an individual unit's values are acquired or written. No calibration contents, device parameters or non-image records were read.

## Ordinary playback stages two values and a gain

`0x0c1a49fe` calls the playback helper at `0x0c1a4314`, which obtains two signed **32-bit** words through `0x0c09cf48`. Mask bits 0 and 1 of the initialized row A independently gate the two outputs: each disabled position yields zero, not the mask bit as an offset. The stored row A mask and both offset words are zero. That proves only the image defaults, not the live row after device initialization.

The helper takes M = max of the two absolute magnitudes. M=0 gives unity. For an accepted nonzero M, the headroom path tests **M+1 ≤ 8,388,606** and divides by **8,388,607**. Those are two distinct constants, not the four-field loader's bound. The gain is saved at `0x0c09f358`. The offset path separately takes the signed low halfword from each word at `0x0c1a4362..0x0c1a4366`; `0x0c09f364` then shifts each left by eight before the two 32-bit stores. The gain therefore uses the magnitudes of the words, whereas the two saved offset operands have the halfword extraction and shift.

```c
// For accepted ordinary playback operands only.
int32_t a = (mask & 1) ? stored_a : 0;
int32_t b = (mask & 2) ? stored_b : 0;
unsigned M = max(magnitude(a), magnitude(b));
float headroom = M ? f32(1.0f - f32(f32(M + 1) / 8388607.0f)) : 1.0f;
uint32_t lane_a = (uint32_t)sign_extend_low16(a) << 8;
uint32_t lane_b = (uint32_t)sign_extend_low16(b) << 8;
```

As a synthetic example with both mask bits set and input words −49 and +17, the saved gain word is `0x3f7fff9c` and the saved offset words are `0xffffcf00` and `0x00001100`. With just bit 1 set, the first offset becomes zero and the gain word is `0x3f7fffdc`. These examples illustrate scaling and gating; they do not supply calibration values.

The staged gain isn't just an unused initialization literal. Two normal codec gain branches load it and multiply it into their gain product at `0x0c09c6e8` and `0x0c09c76a`. The first traced branch then converts that product to a signed fixed-point number with 14 fractional bits and saturates to 20 signed bits (`0x0c09c6f0..0x0c09c6f8`). This checks an ordinary gain consumer, not a hardware register programming sequence or an absolute acoustic gain. The two DC offset words are a different destination from the gain word.

## Checked byte spans

| Half-open file span | Confirmed use |
| --- | --- |
| `[0x087360,0x087364)` | Saved gain RAM pointer, loaded by `0x0c09f358`. |
| `[0x087374,0x08737c)` | Two saved scaled offset RAM pointers, loaded at `0x0c09f364` and `0x0c09f366`. |
| `[0x18c380,0x18c388)` | Integer guard limit `0x007ffffe` and binary32 divisor `0x4afffffe`. |
| `[0x19ef6c,0x19ef83)` | Exact loader diagnostic name including its NUL terminator. |

These **43 bytes** are code-referenced data, not calibration records. The row A initializers were already documented; this pass adds no code roots. **Reproduce:** `python3 -B analysis/verify_xip_playback_dc_compensation.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_dc_compensation.py) validates the pinned image, static operands and synthetic arithmetic without running firmware.

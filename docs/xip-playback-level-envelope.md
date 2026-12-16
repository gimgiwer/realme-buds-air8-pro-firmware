# Main XIP: playback level and envelope coefficient preparation

[Русский](xip-playback-level-envelope.ru.md) · [dB-to-linear gain](xip-playback-db-linear-gain.md) · [Separate software dynamic EQ](xip-dynamic-eq-gain-update.md) · [Playback EQ installation](eq-installation.md)

Stock 1.1.0.90 links two identical local level-setting rows from ordinary playback setup. The helper converts one signed level input and prepares two five-word coefficient groups per logical branch. This is separate from the software dynamic EQ, the ordinary playback volume steps and the [call-path DRC](audio-gain.md). The static reads and arithmetic do not measure, label or prove an active output.

## Which rows the caller supplies

The A2DP setup call at `0x0c1a899a` reaches `0x0c1a3a2c`. The latter loads the literal at `0x0c1a3b24`; it reads the pointer at `0x2c255c2c` and passes its value `0x2c255ccc` to `0x0c0adc54` at `0x0c1a3a74`. The two records there start 16 bytes apart. Each has two unsigned halfwords followed by three binary32 values.

| Offset within each row | Stored value | Direct use |
| --- | ---: | --- |
| `+0x00` | 1 | Tested for nonzero before that branch reads its remaining fields. |
| `+0x02` | 127 | Read as a halfword; the helper keeps its low seven bits. The external effect is not established here. |
| `+0x04` | −4.0 | Signed level input to the existing dB-to-linear helper on this branch. |
| `+0x08` | 2.0 | Input to the first local coefficient group. |
| `+0x0c` | 200.0 | Input to the second local coefficient group. |

The already documented [initial branch word](init-sound-state.md) at `0x200c8f1c` is 3 in the image. Its bit values 1 and 2 independently gate the branches at `0x0c0adc5c` and `0x0c0add60` before the per-row nonzero tests. The halfword loads at `0x0c0add3e` and `0x0c0ade40` use the second halfword in each row (row offsets `+0x02` and `+0x12` from the first row). Neither the identical records nor the two branches identify physical channels.

## Ordinary conversions

The linked −4.0 input takes the nonpositive branch in both cases. Calls at `0x0c0adea2` and `0x0c0ade86` reuse the [greedy dB helper](xip-playback-db-linear-gain.md): the stored −3 and −1 factors give the binary32 result `0x3f21866b` (about 0.6309573). The caller multiplies it by the binary32 literal 8,388,607, then truncates to a signed integer at `0x0c0adeae` and `0x0c0ade92`. The rounded product is `0x4aa1866a` and the integer is **5,292,853** before any later use. This level input is not the measured playback level.

Each of the four group preparations reads a separate float. For the finite ordinary values used here, it updates the group only for a value strictly above the binary32 representation of 0.1 and strictly below 671,088.625. After that comparison, `0x0c0adccc`, `0x0c0add16`, `0x0c0addce` and `0x0c0ade18` multiply by 100. The following unsigned float-to-int conversion truncates the rounded product. The quotient is an **integer** division of 2²⁷ by that integer, not a floating-point reciprocal. The working area starts at `0x200d97ec`. Its group starts are `+0x00`, `+0x14`, `+0x28` and `+0x3c` in row order.

```c
// One group, for the linked positive finite coefficient inputs.
unsigned n = trunc_u32(round_binary32(t * 100.0f));
int32_t q = (1 << 27) / n;
group[0] = q - (1 << 27);
group[1] = 0;
group[2] = q;
group[3] = 0;
group[4] = 0;
```

| Input t | Integer divisor n | Quotient q | First word q − 2²⁷ |
| ---: | ---: | ---: | ---: |
| 2.0 | 200 | 671,088 | −133,546,640 |
| 200.0 | 20,000 | 6,710 | −134,211,018 |

Both records give these same two coefficient groups when their branches are selected. The relation between the two nonzero words of each group is exact, but the reads and stores do not establish the units of t, a time constant in milliseconds, or the hardware recurrence. No register programming or target execution is involved in this reconstruction.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x095ec0,0x095ec4)` | Pointer to the local branch-mask word. |
| `[0x095ed0,0x095ee4)` | Finite arithmetic bounds, factor 100, working-area pointer and level scale. |
| `[0x18bb24,0x18bb28)` | Setup literal pointing to the preset pointer. |
| `[0x23dc2c,0x23dc30)` | Preset pointer. |
| `[0x23dccc,0x23dcec)` | Exactly two 16-byte rows. |

These ranges add 64 typed data bytes. The stored initial branch word and the dB factors are already mapped and are not counted again. Nearby unrelated words stay unclassified. Run `python3 -B analysis/verify_xip_playback_level_envelope.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_level_envelope.py) checks the pinned reads, record values and arithmetic without executing firmware.

# LHDC v5: advertised capability and decoder wiring

English | [Русский](lhdc-lossless.ru.md) · [Firmware analysis](firmware-analysis.md#lhdc-v5-lossless) · [CP operations](codec-operations.md)

**In stock 1.1.0.90, the inspected playback path advertises lossless-related capabilities but does not select a separate lossless decoder.** The owner reports having tested LHDC lossless and that it did not work. The two results are consistent. The static result is about the connected path, not proof that no lossless code exists anywhere in a stripped image. I did not operate the earbuds or execute their firmware in this pass.

See also: [LHDC v5 nominal DSP data](cp8-data-map.md).

## What the flag reaches

- The A2DP descriptor at file `0x209ec0` contains lossless-related flags. The active-device predicate at `0x0c14c3ec` checks the requested mask against `dev+0x42`. The `0x80` feature bit is separate from the `0x40` source bit whose Boolean is stored at `dev+0x40` by `0x0c14c36a`. The latter selects PCM buffer geometry in the traced stream open at `0x0c1a8fb2`; it is not the `0x80` lossless feature.
- Slot 8 initializer `0x00201130` queries `0x80` through the bridge at `0x00209410`. It passes that Boolean in **r3** at the call `0x00201178 → 0x00206ed4`, but the sizing helper overwrites incoming r3 at `0x00206eda` before using it. The helper's separate layout selector in **r2** is zero on this path.
- For initialization `0x002011ac → 0x002061a4`, the Boolean sits in the caller's stack at **+4** (`0x002011a0`), not in the selector register. The selector in **r3** comes from the zeroing at `0x00201136`. The Boolean is not passed to either inner workspace entry. The same feature query **does** affect staging buffer allocation on a separate path starting at `0x00201266`: ordinary 626 B, or 876 B / 1,314 B in the checked rate/width branches. It is not a generally unused feature bit.

## Which implementation is connected

Slot 8 has its own overlay: file text `0x039888..0x042168` (35,040 B), executable view `0x00200b80..0x00209460`; file data `0x05a4cc..0x05bc60` (6,036 B). Slots share address windows. Code in an adjacent flash slot is not automatically callable with slot 8 active. Resident CP routines and explicitly called bridges are separate. All 27 trailing veneers at `0x002092b0..0x00209460` target Main XIP, not another overlay.

The stock initializer registers Thumb pointer `0x00200b89` at `0x00201248..0x0020124a`. Work arrives through the [resident dispatcher](cp-resident-audio.md) and reaches the following fixed direct calls:

| Call site | Destination | Role |
| --- | --- | --- |
| `0x00200bee` | `0x0020651c` | Registered worker calls the utility process function. |
| `0x00206612` | `0x00205f08` | Utility calls the decoder. |
| `0x002060a6` | `0x00204a68` | Decoder calls its per-channel core. |

Searching each halfword in slot-8 text for immediate branches to the recovered workspace entries found the following three accepted call sites. This search is bounded to known destinations; it is not a complete reconstruction of indirect calls.

| Call site | Inner entry | Fourth argument r3 |
| --- | --- | --- |
| `0x00206f3a` | `0x00208c78` | Explicit zero at `0x00206f2e`. |
| `0x002063f2` | `0x00208c78` | Zero from the branch at `0x0020626e`; unchanged before the call. |
| `0x00206416` | `0x00208ce8` | Explicit zero at `0x0020640a`. |

Both entries reject nonzero r3 at `0x00208cca` / `0x00208d3e` and reach the same workspace core at `0x002089c8` on success. The vendor-level meaning of this inner argument is not independently known, so **zero alone is not proof of a named lossy mode**. The stronger evidence is that the advertised Boolean does not select another core in the registered path and the decode chain goes to fixed destinations.

## What the older description misidentified

The stores at `0x002063b2` and `0x002063ba` write **context +0x1c**, a PCM arrangement flag. The utility reads it **after** the decoder call. In two-channel output the nonzero branch interleaves samples from the two planes, for example at `0x0020670e..0x0020671e`. There are separate branches for output widths (loads at `0x002066cc`, `0x00206b1a`, `0x00206b58`). Neither this flag nor the width settings toggle a lossless entropy decoder. A rejection observed in an inner decoder branch is not, without a verified mapping, identification of every lossless frame format.

**Conclusion:** the inspected stock path has feature and buffer plumbing, but no connection to a dedicated lossless decoder was found. That is stronger than “the flag exists” and narrower than “no lossless implementation is linked anywhere.” The image alone does not establish what the source selected during the owner's test.

```sh
python3 -B analysis/verify_lhdc_lossless.py unpacked.bin
```

The [read-only checker](../analysis/verify_lhdc_lossless.py) checks the hash, slot bounds, registration, nominal call chain, flag consumers, argument values and PCM layout anchors. It does not execute the decoder.

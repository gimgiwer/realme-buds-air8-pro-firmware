# Spatial audio in the A2DP playback path (1.1.0.90)

English | [Русский](spatial-audio.ru.md) · [Playback gain](audio-gain.md) · [A2DP decoder selection](cp-audio.md)

The normal A2DP path can request spatial PCM processing even though the four ATS spatial and low-EQ handlers are stubs. The traced path uses fixed coefficients and delay lines. It does not show head tracking, prove which modes are available in the app, or establish that any particular session enabled the processing.

See also: [Upper RAM audio helpers](upper-ram-audio.md).

See also: [Stereo mixing and lane scales](xip-spatial-lane-transition.md).

See also: [Stereo fade and high-rate sample expansion](xip-spatial-transition-control.md).

See also: [Local audio and control labels](xip-audio-ui-labels.md).

See also: [Spatial PCM: delay lines and feedback](xip-spatial-delay-rings.md).

## Initialization and requests

- The entry of `stereo_surround_init` is `0x0c0df258` (unpacked file `0x0c7258`), not `0x2c0df3c0`. The latter is the data alias of the second halfword of a `strd` at `0x0c0df3be`. The initializer's diagnostic loads the name at `0x0c0df49a`; both `0x0c0df27a` and `0x0c0df3d6` request a `0x218`-byte state. The linked A2DP setup reaches the latter call. A2DP setup calls `0x0c1a3a2c` from `0x0c1a899a`. That wrapper calls the initializer at `0x0c1a3ad2` with config `0x2c255c30` and stores the result at `0x20136100`.
- At `0x0c1a888e` the stream setup saves the rate at `0x2013be3c`. It reads stored settings key 27 through `0x0c091aa4` and calls `0x0c1a87b0` at `0x0c1a8894`. The helper also has callers at `0x0c09215a` and `0x0c092162`. It requests 1 only when its input is nonzero, a separate byte for the selected device is nonzero (read via `0x0c07ea6c`), and the unsigned stream rate is **≤95,999**. The comparison at `0x0c1a87e6` branches to a request of zero at 96,000 and above. Both paths write through `0x0c1a39f0` to `0x200ce140`. This establishes a settings-path gate, not a limitation of all DSP paths.
- The four ATS entries at `0x0c0edc98`, `0x0c0edc9c`, `0x0c0edca0` and `0x0c0edca4` each run `movs r0,#1; bx lr`. They do not update the request.

## Where it processes PCM

The upper-SRAM callback at `0x0035f1c0` calls `audio_process_run` (BL `0x0035f24e` → `0x002c438c`). The buffer worker applies software gain and compares requested state at `0x200ce140` with the last applied request at `0x200ce138`. On a change with non-null state, `0x002c43ea` calls the veneer to `0x0c0df638`. The spatial processor runs at `0x002c43fc` → `0x002c4760` → `0x0c0df690`.

- Enable sets pending flag `ctx+0x98` and zeros counter `+0x94` at `0x0c0df676`. The handler increments the counter and tests **greater than nine** at `0x0c0dfa46` before setting active `+0xa0` and clearing histories. This is the **10th invocation**, not 10 ms.
- Fade step at `0x0c0df338` is `0.1 / N`, where `N` is the requested size in `r6` at init. The constant at `0x0c0df4a4` is `0x3dcccccd`. At `0x0c0dff1c` the mixer takes `dry × (1 − w) + wet × w`. Disable clears the target at `0x0c0df658`; below one step the fade clears the active flag at `0x0c0dff8c`. A separate disable counter crosses nine at `0x0c0dfa18` before cleanup. Neither counter establishes elapsed time.
- The traced A2DP setup passes stacked values `(0,1)` to the spatial initializer. The first selects a constructor branch and the second makes it store 0 at `ctx+0x70`. Its one-lane branch at `0x0c0dfb2c` reads every other word starting at the lane index in `ctx+0x74`, not the average of both lanes. The second spatial output store at `0x0c0df750` is gated on `ctx+0x70`. Separately, if the worker has one software channel and two hardware channels (halfword `0x0201` at `0x200ce120+8`), it compacts even-indexed samples at `0x002c4420` (words) or `0x002c44a8` (halfwords), passes them to the **later** processor at `0x002c4454` → `0x0c0de814`, and duplicates its output backward in place at `0x002c447e` or `0x002c44d8`. Neither the intermediate lane nor the conditional duplication proves all playback is mono or identifies which ear receives a physical channel.

## Preset, coefficients and delay state

`0x0c0defe4` copies a 96-byte preset at file `0x23dc30`. Six signed words at `+0x10..+0x24` (400, 353, 215, 400, 130, 400) size the delay rings. The setup caps each at 600 and allocates four-byte elements. The 13 floats at `+0x28..+0x58` (70, 70, 50, 40, 50, 51, 30, 53, 110, 95, 80, 90, 130) are scaled by `0.01f` (literal `0x0c0df24c`). The final word at `+0x5c` is 1.

The coefficient selector at `0x0c0df194..0x0c0df1a6` adds `1024 × (min(preset[+0x5c], 2) + ctx[+0x210])` to each bank base. The initializer zeros `ctx+0x210`, so the linked preset selects index 1. In one-lane mode `0x0c0e086c` copies 256 bytes from the first or second bank depending on `ctx+0x74`; the other mode copies both. Each selected slice is installed as [64 reversed words](upper-ram-spatial-fir-block.md). The source is read backward and the destination written forward in both the single-bank branches (`0x0c0e0886`, `0x0c0e08a4`) and the paired branch (`0x0c0e08c6`, `0x0c0e08ce`). The following are the inspected slices for a zero `ctx+0x210`:

| Index | First bank (RAM, file) | Second bank (RAM, file) |
| ---: | --- | --- |
| 0 | `0x200c8f6c`, `0x23eef0` | `0x200c9b6c`, `0x23faf0` |
| 1 | `0x200c936c`, `0x23f2f0` | `0x200c9f6c`, `0x23fef0` |
| 2 | `0x200c976c`, `0x23f6f0` | `0x200ca36c`, `0x2402f0` |

The call at `0x0c0e0734` reaches initializer `0x0035df14` via a veneer, with **64 taps and 128 samples per full block**. `0x0c0df864` calls the FIR path and `0x0c0df8a6` enters a separate filter/delay/mix stage at `0x0c0e03e0`. Init divides the working count into blocks and remainder of 128 at `0x0c0df284..0x0c0df2cc` and halves that count above 48,000 Hz, separately from the settings gate at 96,000 Hz. No orientation feed into the traced selector was identified.

## Reproduce

Run `python3 analysis/verify_spatial_audio.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_spatial_audio.py) verifies the hashed image, request branches, processor entry and calls, transition constants, the preset and all six coefficient slices without executing firmware.

# Main XIP: ANC Assist pilot delay, ratio window and thresholds

[Русский](xip-anc-assist-pilot-config.ru.md) · [ANC Assist frame preparation](xip-anc-assist-core.md) · [Initialized configuration](init-peripherals.md) · [Local pilot gain step](xip-wd-guarded-state-step.md)

In stock firmware 1.1.0.90, four scalar settings and two threshold arrays in `AncAssistConfig` feed the local pilot-processing branch. Their locations and defaults below are verified from the stock initialized bytes, not read from a running device. The stored bucket-enable flag is **0**. This report does not establish an active pilot, a physical input identity, an acoustic level or a user-selectable ANC mode.

See also: [Pilot phase and quarter-wave lookup](xip-pilot-quarter-wave.md).

See also: [Pilot interpolation and filter history](xip-anc-assist-interpolation.md).

## Configuration source and copies

Let C start at file `0x241c50` (initialized address `0x200cbccc`). The existing ANC constructor copies the complete block at `0x0c1b4c4a`. If C+0x2c is nonzero, its local setup calls the pilot reset helper at `0x0c1b4d06` → `0x0c0e3404`. That helper copies **188 bytes** starting at C+0x250 into its local pilot object P. The config-update path `0x0c0e21d0` compares the old and incoming words at +0x2c, +0x260 and +0x2bc. A difference at any of those locations takes the early 188-byte subrange copy at `0x0c0e226a` and pilot reset at `0x0c0e227c`, before the full-block copy. The separate copy of **72 bytes** from +0x208 at `0x0c0e2232` is gated by a change at +0x28; that copy alone does not identify roles for its individual words.

| Relative to C | Unpacked file | Initialized value | Direct local role |
| --- | --- | --- | --- |
| +0x254 | `0x241ea4` | 4 | History delay in half-rate samples at `0x0c0e370c`; also read as P+4 during reset. |
| +0x258 | `0x241ea8` | 25 | Number of pilot-worker blocks accumulated per ratio at `0x0c0e37d4`. |
| +0x25c | `0x241eac` | 300 | P+0x0c passed to the generator-init arithmetic; it is multiplied by 8. |
| +0x260 | `0x241eb0` | 0 | Separate optional comparison enable at `0x0c0e39d4`. |
| +0x264..+0x28f | `0x241eb4` | 11 binary32 values | Bank chosen when live context +0x7d4 is nonzero. |
| +0x290..+0x2bb | `0x241ee0` | Same 11 binary32 values | Bank chosen when live context +0x7d4 is zero. |

## Half-rate alignment and blockwise ratio

When the local pilot flag is nonzero and the second pointer group has lanes, call `0x0c0e2430` enters worker `0x0c0e3584` with C's live copy and the ordinary frame count. The two local filtering loops in `0x0c0e35b6..0x0c0e362e` and `0x0c0e366c..0x0c0e36e4` write two samples for each group of four. For the existing 120-sample call boundary that leaves **60** samples in each filtered plane. The history loop at `0x0c0e3714..0x0c0e3752` keeps the previous plane's last D samples before copying in the new plane, where D is C+0x254. The correlation loop reads the first 60 words of that concatenation. With D=4 and synthetic previous and current planes **0..59** and **100..159**, the delayed input is **56..59, 100..155**, and **156..159** are retained for the next block.

At `0x0c0e37ca..0x0c0e37f0` the loop adds the product of the delayed samples and a separately filtered plane to the numerator, and the squares of the delayed samples to the denominator. The per-block counter is incremented **before** comparing against C+0x258. On block 25 from reset the code divides the accumulated cross sum by the accumulated reference energy, keeps the new ratio only when **−10 < ratio < 10** for ordinary finite inputs, then clears both sums and resets the block counter. It does not average 25 precomputed ratios. The checks at `0x0c0e3804..0x0c0e381c` reject equality at both bounds and leave the previous stored ratio unchanged in that case.

The local generator-init calls at `0x0c0e3520` and `0x0c0e353a` read P+0x0c and enter `0x0c0e3ba0`. That helper shifts the argument left by three, writes **2400** as a binary32 scalar and separately stores its binary32 reciprocal. The ordinary positive-step gain branch at `0x0c0e3d62..0x0c0e3d66` loads the saved step to limit an increment towards a target. The input word 300 is therefore a scale for the local arithmetic; these reads do not identify it as a frequency or a measured time.

## Optional threshold comparison

The two exact banks have the same binary32 words in this image. Rounded for readability: **5.64, 1.5648, 0.6956, 0.4672, 0.4089, 0.2694, 0.1853, 0.1373, 0.0629, 0.0325, 0.0043**. The selector chooses the address, not those values' identities: nonzero context +0x7d4 selects C+0x264 at `0x0c0e39e8`, whereas zero selects C+0x290 at `0x0c0e3b12`.

With C+0x260 nonzero and finite inputs, the loop at `0x0c0e39f0..0x0c0e3a82` tests the newest stored ratio and **seven previous ratios** against each threshold in index order. It selects the first index whose threshold is strictly below all eight. If none qualifies, `0x0c0e3a84..0x0c0e3adc` chooses index **11** only if all eight ratios are strictly below the final threshold. Otherwise the previous candidate is retained. For example, eight ratios of 0.75 give index **2**; if the newest equals threshold 2 exactly, the search continues to index **3**. This is the intermediate candidate at P+0x11c, not proof of an immediate output. The following code separately scans 20 stored candidate halfwords before allowing a committed index update.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x241ea4,0x241eb0)` | Delay, ratio block count and generator-init input words. |
| `[0x241eb0,0x241eb4)` | Optional comparison enable word. |
| `[0x241eb4,0x241ee0)` | Eleven exact binary32 thresholds for the nonzero selector. |
| `[0x241ee0,0x241f0c)` | Eleven exact binary32 thresholds for the zero selector. |

These **104 bytes** are promoted from the existing bounded opaque `AncAssistConfig` block, not counted as new unclassified area. Neighboring fields are not promoted simply because they are copied. Run `python3 -B analysis/verify_xip_anc_assist_pilot_config.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_anc_assist_pilot_config.py) verifies the byte witnesses and ordinary synthetic examples without executing firmware.

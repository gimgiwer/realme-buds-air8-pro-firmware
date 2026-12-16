# Spatial playback: local delay-ring setup and one feedback step

English | [Русский](xip-spatial-delay-rings.ru.md) · [Spatial preset and lane path](spatial-audio.md) · [Separate FIR block](upper-ram-spatial-fir-block.md) · [Allocation helper](xip-playback-deq-workspaces.md)

In stock **1.1.0.90**, the [96-byte spatial preset](spatial-audio.md#preset-coefficients-and-delay-state) supplies six stored lengths. The checked A2DP setup builds one group of six float rings; a separate constructor mode can allocate two groups. This report follows the first ring's ordinary feedback and traversal, not the whole spatial response.

See also: [Spatial PCM: filtering before the delay lines](xip-spatial-delay-prefilter.md).

## From the preset to each ring

At `0x0c1a8986` the local caller sets its third argument to 1. Its call at `0x0c1a899a` reaches the setup wrapper, which saves that argument at `0x0c1a3a38` and passes stacked words **(0, 1, preset pointer)** at `0x0c1a3ab8..0x0c1a3ad2`. The two first words are distinct inputs. The constructor reads them at `0x0c0df25c`: the first zero chooses `0x0c0df3d2`, and the second word 1 leads to storing mode 0 at `0x0c0df280..0x0c0df282`. On that constructor branch a second word 2 would instead store mode 1 at `0x0c0df3e2..0x0c0df3ea`.

The call at `0x0c0df3c4` passes the preset to `0x0c0defe4`, which copies 96 bytes from the stored pointer. The six signed lengths at preset +0x10 through +0x24 are capped above at 600 via comparisons at `0x0c0deff6..0x0c0df08c`. With the six positive stock words, no cap is applied. The descriptor bases are at C+0x11c+16j and, for the optional group, C+0x188+16j. The allocation paths at `0x0c0df11a..0x0c0df180` and `0x0c0df1e0..0x0c0df246` store the length at descriptor +0 and the same zero-filled allocation pointer at +4 and +8. These are **base and current cursor**, not two allocations. The first group is allocated in either case; only mode **exactly 1** at `0x0c0df184..0x0c0df186` reaches the second group.

| Ring index | Stock working words | First group descriptor offset | Second group offset |
|---:|---:|---|---|
| 0 | 400 | `0x11c` | `0x188` |
| 1 | 353 | `0x12c` | `0x198` |
| 2 | 215 | `0x13c` | `0x1a8` |
| 3 | 400 | `0x14c` | `0x1b8` |
| 4 | 130 | `0x15c` | `0x1c8` |
| 5 | 400 | `0x16c` | `0x1d8` |

Those six 4-byte buffers total **7,592 bytes** for one group or **15,184 bytes** for two groups of the same lengths, excluding other state and allocator overhead. Bank selection and the 64-tap FIR are separate from these ring requests.

## First-ring write, wrap and effect on the mix

The playback call at `0x0c0df8a6` passes the first descriptor via the address formed at `0x0c0df7c6` and stacked at `0x0c0df880`. The callee retrieves it at `0x0c0e046e`. In the ordinary finite stage at `0x0c0e04f8..0x0c0e0570`, the ring writes a fresh value from its two scratch inputs and old ring value. Separately it takes the **old** ring value minus the drive and fuses that result into a working mix word. The mix scale comes from C+0x30 at `0x0c0e051c`, namely binary32 0.5 for the stored preset field 50 multiplied by the constructor literal `0.01f`. R32 denotes one binary32 rounding.

```text
drive = FMA(filtered_scratch_sample, 0.5, input_scratch_sample)
old = *cursor
*cursor = FMA(old, 0.5, drive)
cursor -= 4
if cursor < base: cursor += 4*length
mixed = FMA(R32(old - drive), scale, prior_mix_word)
```

The ring starts at base. The update decrements the byte cursor by four and uses an unsigned address comparison; on crossing below base, it adds four times the length. The 400-word first ring therefore visits indices **0, 399, 398, …, 1, 0**. That is a revisit after **400 working samples**, not a wall-clock duration.

For an isolated synthetic step with both scratch inputs 1, old ring value 0 and prior mix word 10, the drive is 1.5, the ring stores 1.5 and the mix becomes 9.25. When the same cell is visited again with the same drive and prior mix word, it stores 2.25 and the mix remains 10. The difference uses the old cell, not the new value.

## Checked file spans

| Half-open file span | Direct load | Value |
|---|---|---|
| `[0x0c724c,0x0c7250)` | `0x0c0df01e` | `0x3c23d70a`, preset percentage scale |
| `[0x18bb44,0x18bb48)` | `0x0c1a3ab8` | `0x2c255c30`, existing spatial preset |

These **8 bytes** are new annotations. The adjacent FIR bank pointer words belong to the separate [FIR report](upper-ram-spatial-fir-block.md). No code roots are added.

```sh
python3 analysis/verify_xip_spatial_delay_rings.py unpacked.bin
```

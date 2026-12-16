# Main XIP voice scene analysis and state transitions

English | [Русский](xip-voice-scene-analysis.ru.md) · [Voice DSP presets](ram1-voice-dsp.md) · [CP0 RMS](cp0-audio-utilities.md) · [Scene literals](xip-peripheral-literals.md)

Static evidence for stock firmware **1.1.0.90**. This voice-scene callback reports an internal classification and a scalar to its caller. The analysis does not identify physical scene categories, user modes, or how often either state is used. It did not execute the firmware.

See also: [Voice: two uses of the same block exponent](cp0-voice-block-exponent-join.md).

## Module and two previous RMS values

The two-word descriptor prefix at file `0x206e48` contains the table pointer `0x2c21eccc` and module ID `0x010c00`. Its already documented method words at file `0x206ccc` are `0x0c1071f9` (constructor), `0x0c107229` (process) and `0x0c1075d9` (setter). At `0x0c107208..0x0c10721e` the constructor allocates 608 bytes of instance state and a separate 20-byte parameter record, installing the table and parent pointer. The setter accepts exactly 20 bytes, copies them, clears the visit counter at instance +12 and zeros the working fields at offsets 20–35 and 80–607. It does not merely store a pointer or reset every state field. The stock parameter record already documented at `0x00a3b8` is **(1, 66, 800.0, 132, 8.0)**; the fields below refer to its layout, not assumed live values.

On the ordinary analysis path the local formats `0x0200` and `0x0403` use the [signed-16 and binary32 RMS workers](cp0-audio-utilities.md) at `0x00207fe4` and `0x00208088` respectively. The signed-16 call reads its sample count from the parent and its scale exponent from the input descriptor. The binary32 call passes that same parent sample count without the exponent. The entry shifts its two preceding RMS results forward at `0x0c107290..0x0c107296` and stores the fresh RMS at `0x0c1072b8`. The comparison value A computed at `0x0c1072d0..0x0c1072e2` is **0.5 × (the two preceding RMS results)**. Neither format includes the fresh result in A on that invocation.

## Two trackers and a ratio history

While the visit counter at offset 12 is at most 59, the worker increments it and uses limit 25 for both tracker counters. Thereafter the limits come separately from parameter offsets 4 and 12 (66 and 132 in the stock record). It increments the two tracker counters at instance offsets 36 and 40 before the comparison only when parent byte `0x5c` is zero. At each tracker, rollover is strict **counter > limit**. The below model is for finite values and uses `f32` for a separately rounded operation; it omits the scene transition triggered on the second rollover, described below.

```c
if (counter > limit) {
    float prior_min = min(A, held_min);
    counter = 0;
    running_min = prior_min;
    held_min = A;
    if (second) noise = fmaf(noise, 0.1f, f32(prior_min * 0.1f));
} else {
    running_min = min(running_min, A);
    held_min = min(held_min, A);
    if (fmaf(2.0f, running_min, 1.0f) > A)
        noise = fmaf(noise, 0.9f, f32(A * 0.1f));
}
```

The first tracker does not update noise on rollover. The second rollover weights both terms by **0.1**, not an ordinary **0.9/0.1** update. The two noise fields are at instance offsets 68 and 72; regular arithmetic is at `0x0c10743c..0x0c107484` and rollover arithmetic at `0x0c107326..0x0c10735e`.

At `0x0c10739c..0x0c1073d8`, alpha is the first noise field divided by **parameter at offset 8 + stored 1e−6**, clamped to [0,1] for finite inputs. The history covers 132 binary32 words in instance offsets [80,608). The loop at `0x0c1073e0..0x0c1073fc` shifts old H[1..131] down by one. It separately finds **min(alpha, old H[0..130])**; the compared elements differ from the copied elements. Old H[131] is copied but is not compared on this pass. It stores the minimum at instance +76 and the unminimized alpha in H[131] at `0x0c107402..0x0c10740e`.

## Scene state and published fields

Let B be the second noise field. At `0x0c107406..0x0c107426`, **FMA(4, B, 0.5) > A** increments the below counter at instance offset 44 and clears the separate above counter at offset 48. Otherwise the state-1 transition logic at `0x0c107492..0x0c1074e0` requires the previous above counter to be **>2**, the below counter **>25**, and B **strictly below** the parameter at offset 16 (8.0 in the stock record). If that test fails the above counter increments. The qualifying path clears offsets 40 and 44, saves A at offset 64, and sets state 1 if it was previously zero. Exit from state 1 is separate: on the second tracker rollover, the updated B **strictly above** that parameter clears the state at `0x0c107364..0x0c107376`. Equality satisfies neither transition.

| Ordinary mode word | Parent scalar +`0x68` | Parent state byte +`0x5e` |
|---:|---|---|
| 0 before RMS | 0 | 0 |
| 1 | Current alpha | Current internal state |
| 2 | Current alpha | 0 |
| 3 | 0 | Current internal state |

Mode 0 also clears both noise fields. An earlier override applies if parent byte `0x5d` is nonzero and the **previous** saved minimum at instance +76 is nonzero: it publishes that minimum instead, clears the state output byte and skips fresh RMS and tracker processing. On entry, before either early exit, it publishes the prior first noise field to parent +`0x6c` after truncating, selecting the signed low halfword, and converting back to float. This is not a saturating conversion or a live gain setting.

For example, with current alpha 0.6, old H[130]=0.7 and old H[131]=0.05, and every other old entry at least 0.7, the saved minimum is **0.6**, not 0.05; H[130] nonetheless becomes 0.05 after the shift. A second rollover with prior B=4 and selected minimum 6 gives **1.0**, not 4.2. These are isolated stage checks on synthetic inputs.

## New byte evidence

The already typed scene vtable and process constants are verified, not counted again. This pass adds the following 20 bytes of data. The Main XIP entry witnesses are the three existing table methods above; neither CP0 RMS target is a new root.

| Half-open unpacked range | Evidence |
|---|---|
| `[0x0ef60c,0x0ef610)` | Setter status word `0x80000010`, loaded directly at `0x0c107608` for a record whose size is not 20 bytes. |
| `[0x19e13c,0x19e140)` | Odd binary32 RMS pointer `0x00208089` loaded at `0x0c1b6132`. |
| `[0x19e61c,0x19e620)` | Odd signed-16 RMS pointer `0x00207fe5` loaded at `0x0c1b6612`. |
| `[0x206e48,0x206e50)` | Scene method-table pointer and module ID only; following words are not reclassified. |

```sh
python3 analysis/verify_xip_voice_scene_analysis.py unpacked.bin
```

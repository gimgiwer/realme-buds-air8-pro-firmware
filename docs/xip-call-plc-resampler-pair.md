# Main MCU: the paired 8 kHz call PCM converters

English | [Русский](xip-call-plc-resampler-pair.ru.md) · [Call workspaces](xip-call-codec-workspaces.md) · [RAM2 wrappers](ram2-utilities.md#sample-rate-processing-callbacks) · [Signed-16 recurrence](ram2-resample-recurrence.md)

The local call concealment wrappers in stock **1.1.0.90** put an expansion and a reduction around their **8 kHz** PCM handoff. Both converters use the same linked four-section filter preset, but each has its own working state and the order of filtering and sample selection differs. That does not make the pair an identity, establish a wireless codec's rate, or measure live output.

## Constructor selections and their exact table

The 8 kHz branch at `0x0c0e1152..0x0c0e1174` allocates a 240-byte scratch array and calls factory `0x0c1b46a0` twice, passing `(60,16,0)` and `(120,16,4)`. It saves scratch, first converter and second converter at object offsets +4, +8 and +12. Other configured rates take the local path without this converter pair.

At `0x0c1b46c8..0x0c1b46ce`, the unsigned comparison against 7 bounds the eight-byte `TBB` table at file `0x19c6d2..0x19c6da`. The branch target is `0x0c1b46d2` plus twice the selected byte.

| Mode | Entry byte | Target | Factor | Method order |
|---:|---:|---|---:|---|
| 0 | `0x16` | `0x0c1b46fe` | 2 | Repeat first |
| 1 | `0x29` | `0x0c1b4724` | 3 | Repeat first |
| 2 | `0x3c` | `0x0c1b474a` | 4 | Repeat first |
| 3 | `0x4e` | `0x0c1b476e` | 6 | Repeat first |
| 4 | `0x63` | `0x0c1b4798` | 2 | Filter first |
| 5 | `0x75` | `0x0c1b47bc` | 3 | Filter first |
| 6 | `0x87` | `0x0c1b47e0` | 4 | Filter first |
| 7 | `0x04` | `0x0c1b46da` | 6 | Filter first |

The local 8 kHz chain uses only modes **0 and 4**. Mode 0 passes 16,000 and twice its requested length to the filter factory at `0x0c1b46fe..0x0c1b470e`. Mode 4 passes 16,000 and its original length at `0x0c1b4798..0x0c1b47a6`. Both therefore initialize a filter at design rate 16,000 for 120 samples, one lane, from RAM alias `0x200c5234` (file `0x016cbc`, [already documented](ram2-resample-recurrence.md)). The separately returned state pointers and odd callbacks are written at wrapper offsets +20/+24. Neither stage reuses the other's state.

## Local order before and after the handoff

The ordinary decoded PCM entry is `0x0c0e11b8`; the alternate local PCM entry is `0x0c0e11f8`. In the 8 kHz branch each passes 60 input halfwords to mode 0, uses the 120-halfword scratch area for the intervening PCM call, and then passes 120 halfwords from the scratch to mode 4. The three local call joins are `0x0c0e11d2..0x0c0e11f4` or `0x0c0e1210..0x0c0e1238`. The alternate entry passes through its extra incoming argument, but uses the same counts, buffers and converters. This trace stops at the intervening PCM call boundary and does not infer its implementation.

Both stages call veneer `0x0c1b58d0` to RAM2 wrapper `0x002c32b8`. It passes width 16, lane count 1 and factor 2 from wrapper offsets +8/+12/+16, then loads and invokes the state/method pair at `0x002c32c8..0x002c32cc`.

- **Before the handoff:** mode 0 installs `0x002c3001`. Its signed-16 loops copy input samples backward by groups, once per copy phase, to form the repeated sequence. It selects the expanded length and tail-calls the shared signed-16 IIR at `0x002c3108..0x002c311a`. For one lane and factor 2 the input indices in scratch are 0, 0, 1, 1, …, 59, 59 **before filtering**.
- **After the handoff:** mode 4 installs `0x002c2e49`. At `0x002c2e72..0x002c2e74` it filters the whole 120-sample block first. The signed-16 group loop then advances the read position by two and the output position by one (`0x002c2ee6..0x002c2f0e`). With one lane, the retained filtered indices are 0, 2, 4, …, 118.

```text
scratch[2*i : 2*i+2] = [input[i],input[i]]  for i = 0..59
filter16_in_place(first_state, scratch, 120)
local_pcm_handoff(scratch)
filter16_in_place(second_state, scratch, 120)
output[i] = scratch[2*i]                      for i = 0..59
```

This shows the data order for the matching signed-16, one-lane case. The filter calls include their own signed-16 conversion, rounding and saturation; the second loop keeps those filtered words, not the original repeated ones.

## Checked file span

The **8 bytes** in `[0x19c6d2,0x19c6da)` are newly typed as the bounded selector offsets. The already mapped four-section coefficient row is not counted again, and the adjacent literal pools are outside this annotation. At `0x0c1b4806` the proven terminal call to `0x0c1b60c0` prevents falling through to those pools in the static walker. The [offline checker](../analysis/verify_xip_call_plc_resampler_pair.py) checks the pinned table, ordinary callbacks, length and order witnesses, and synthetic index arithmetic without executing firmware.

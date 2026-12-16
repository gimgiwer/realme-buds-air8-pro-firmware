# Main RAM2: lane adapter around playback dynamic EQ

English | [Русский](ram2-playback-eq-lane-adapter.ru.md) · [EQ gain calculation](xip-dynamic-eq-gain-update.md) · [Dry/wet blend](ram2-playback-dynamic-eq-blend.md)

In **1.1.0.90**, the Main RAM2 playback wrapper has a local lane-adjustment branch before and after the dynamic EQ call. For its checked two-to-one branch, it keeps the even input words, processes the compacted prefix, and then writes each processed word back to two positions. It does **not** average the two input lanes. This statement concerns the wrapper's buffer order, not a physical left/right assignment, negotiated codec or observed route.

## Stored configuration versus setup arguments

The local XIP setup at `0x0c1a3a2c` loads the record address `0x200ce120` at `0x0c1a3a32`. It writes the incoming width argument to +0, the third argument to the lane-count byte +8, and the fourth argument to lane-count byte +9 (`0x0c1a3a3a/0x0c1a3a4e/0x0c1a3a50`). The small third-argument value is also what setup supplies to the EQ constructor as its channel-count argument (`0x0c1a3adc/0x0c1a3af0`); the resulting object pointer is saved at +`0x10` in `0x0c1a3af4`. The constructor stores its fourth register argument as the channel count at object +`0x10` (`0x0c0de61c/0x0c0de62e`). These are two different records with a field at the same offset.

Before setup, the initialized width byte is **24**, both lane-count bytes are **2**, and the EQ-object pointer is zero. This initialized lane pair is the **equal-count case**, not evidence that the checked compaction ran. The setup writes are a separate source of runtime values.

## Exact local copy order for complete pairs

The ordinary worker at `0x002c438c` takes the sample-word count from the incoming byte length: shift right by 2 for the 24-bit-in-word path, by 1 for the signed-16 path (`0x002c4394..0x002c43a2/0x002c44f6`). The [initial sample shift and software-gain path](xip-playback-software-gain-route.md) run earlier; “input” below means the **prepared buffer at the lane adapter**, not necessarily the samples at the worker's entry.

At `0x002c4400..0x002c4410`, equal count bytes skip the adaptation. For unequal counts the checked branch requires the little-endian halfword at +8 to be **`0x0201`**: +8 is 1, +9 is 2. On this branch, for an ordinary even number **2N** of words in complete pairs, the forward loop copies source word **2j** to prefix word **j**, `j=0..N−1`. The 24-bit-in-word loop uses an explicit input index stepping by two (`0x002c441c..0x002c442c`); the 16-bit loop uses a destination pointer stepping by two bytes, with a source addressing expression that advances by four bytes (`0x002c449a..0x002c44b2`). In both cases the code halves the count (`0x002c442e/0x002c44b4`). That **N** goes to the ordinary EQ call at `0x002c4450..0x002c4454`, not the original 2N.

After the EQ call the wrapper rereads the lane pair (`0x002c4458..0x002c4468`). With the same `0x0201` configuration, it starts from the last word of the processed prefix and walks backward. It writes that word to positions **2j+1 and 2j** before advancing to j−1. The backwards order prevents writes from overwriting earlier prefix entries before they have been read. The word and halfword layouts implement the same order (`0x002c4470..0x002c448e/0x002c44b8..0x002c44e8`). Neither loop adds the dropped lane, changes sample width, or performs its own rounding.

```text
# Complete paired buffer, unchanged lane configuration across EQ.
for j = 0 .. N-1: samples[j] = samples[2*j]
dynamic_eq(samples, N)
for j = N-1 .. 0:
    x = samples[j]
    samples[2*j+1] = x
    samples[2*j] = x
```

For example, the prepared six-word buffer **[12, 90, −3, 80, 7, 70]** becomes the three-word prefix **[12, −3, 7]**. If the EQ returns a synthetic prefix **[11, −2, 8]**, backward duplication gives **[11, 11, −2, −2, 8, 8]**. This example does not model the EQ or assert a default lane count in playback.

## Checked file spans

These 11 bytes are directly referenced setup or initialized data. The RAM2 record pointer literal and worker code were already mapped.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x18bb20, 0x18bb24)` | Local setup record address, loaded at `0x0c1a3a32`. |
| `[0x2440a4, 0x2440a5)` | Initial sample-width byte, read at `0x002c4394`. |
| `[0x2440ac, 0x2440ae)` | Initial lane-count pair, read at `0x002c4400/0x002c4402`. |
| `[0x2440b4, 0x2440b8)` | Initial EQ-object pointer slot, read at `0x002c443c`. |

Run `python3 -B analysis/verify_ram2_playback_eq_lane_adapter.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram2_playback_eq_lane_adapter.py) pins the addresses and code and verifies both copy directions in synthetic host examples without executing firmware.

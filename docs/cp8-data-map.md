# CP slot 8: LHDC v5 decoder tables

English | [Русский](cp8-data-map.ru.md) · [CP audio](cp-audio.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90**, CP slot 8 has code at unpacked offsets `0x039888..0x042168` and initialized data at `0x05a4cc..0x05bc60`. This pass documents **3,846 bytes in 28 disjoint spans**. It follows ordinary playback consumers. File ranges are half-open; code addresses use the `0x0020…` instruction view, and the slot's data load base is `0x20010300`.

See also: [LHDC v5 nominal DSP kernels](cp8-dsp-code.md).

## Channel lookup, transform layout and numeric tables

| File span | Shape | What reads it |
| --- | --- | --- |
| `0x05a636..0x05a638` | One halfword initialized to 200 | The A2DP initializer stores 120 for a sample-rate argument of 192,000, or 200 otherwise (`0x00201254..0x0020126c`). The later A2DP path reads that halfword for a queue-count check at `0x00201550..0x0020155c`. This is not a sample rate or a fixed latency. |
| `0x05a6bc..0x05a6c0` | Four bytes: `[0,0,1,2]` | A selector limited to 0–3 is mapped before forwarding to the channel utility at `0x002010c8..0x002010d6`; initialization uses the same lookup at `0x002012e4..0x002012f2`. This is not a physical left/right assignment. |
| `0x05a6c0..0x05a6d8` | Permutation of 0–23 | Transform data layout for length 120. Load at `0x00202606`; the result is used as an eight-byte index at `0x00202614`. |
| `0x05a6d8..0x05a708` | Permutation of 0–47 | Length 240. Load at `0x0020199e`, index at `0x002019aa`. |
| `0x05a708..0x05a768` | Permutation of 0–95 | Length 480. Load at `0x002030de`, index at `0x002030ec`. |
| `0x05a768..0x05a868` | 64 strictly increasing words, from 6 to 4,096 | Adaptive step lookup at `0x0020452e` and `0x0020455e`; it adds or subtracts the table step from a running value. One update clamps the index at 63 (`0x002045f8`). |
| `0x05a868..0x05a968` | 256 bytes | Byte integer logarithms: entry zero is 0, entries 1–255 are `floor(log2(n))`. Consumers include `0x00204a34` and `0x002050ec`; wider inputs can be shifted before lookup (`0x00204974`, `0x00204a46`). The zero handling and offsets in the enclosing routines are separate from the table. |
| `0x05a968..0x05a978` | Two eight-position permutations | The utility picks a row using one internal state bit at `0x00205fde..0x00205fe4`. These are internal ordering bytes, not a radio field map. |
| `0x05a978..0x05a988` | Two eight-position permutations | Workspace-record preparation reads them at `0x00204020` and `0x0020416e` and alternates the row as it walks eight-byte groups. |

The transform layout branch is at `0x00201940`. Its three arrays all have the same formula: for table length `n`, emit `i+j+k×(n/3)` with `i=0..3` outermost, `k=0..2` innermost and `j` running through `[0,4]`, `[0,4,8,12]` or `[0,16,4,20,8,24,12,28]` respectively. The checker regenerates all three byte sequences. The lengths 120/240/480 are DSP block arguments here, not a list of supported Bluetooth sample rates.

## Decoder workspace initialization and scaling

The ordinary setup at `0x00204294` calls `0x00203d58`, which uses the address selector at `0x00207f84` with variants 0, 1 and 2. That selector uses six rows of three pointers at `0x05afc4..0x05b00c` for exact numeric keys **240, 480, 481, 482, 960, 1920**. These are internal layout keys, not advertised capabilities. The first variant reads a 32-byte record (`0x00203d86..0x00203fa4`); the other variants rearrange eight-byte groups and install 136 bytes each (`0x00204118`, `0x00204260`). Pointer boundaries and sizes agree exactly with three adjacent families:

| File span | Meaning proven by this pass |
| --- | --- |
| `0x05b00c..0x05b024` | Two 12-byte setup records selected at `0x00207f58` and loaded into decoder state at `0x00204430..0x0020447a`. |
| `0x05b024..0x05b0e4` | Six 32-byte records (variant 0). |
| `0x05b0e4..0x05b414` | Six 136-byte records (variant 2). |
| `0x05b414..0x05b744` | Six 136-byte records (variant 1). |
| `0x05b744..0x05b9c4` | Exactly 160 32-bit words. Setup at `0x0020447e..0x0020449c` transforms and stores them at decoder context `+0x9cc`. The normal decode path passes that same pointer at `0x00205852..0x00205858` to `0x00204628`; the worker converts a selected signed word to float and scales by 2⁻²⁰ at `0x00204672..0x0020467a`. The range and use are known, not the meaning of every stored value. |

### Normalized size thresholds

The 18 eight-byte rows at `0x05b9c8..0x05ba58` hold an ascending comparison column and a cap column. At `0x002042c4..0x002042d2`, setup compares the integer quotient `100 × size_argument / duration_parameter` to column 1. It selects the first qualifying row and uses its second word, scaled by the duration with division by 100. At `0x0020437a..0x00204398`, a value above 220 chooses the final row's cap directly; the stored first word of the final row is **1,000**, but the checked branch does not compare against it. The caps span **120–1,920** before scaling. This describes local allocation/scaling behavior: neither column is an observed on-air bitrate, a negotiated MTU or a proof of mode availability.

## Names and scope

The ordinary initializer calls `0x0020619c` at `0x00201148`. It returns `BES-LHDC-5.2.0_231221_115112` from `0x05a9ac`: a linked build label, not a version negotiated with a phone. The annotated strings also include the CP decode/initialization/discard labels, utility labels for setup, buffer size, channel, sample count and decode, and the three referenced format/length/channel diagnostics. Each string span ends at its NUL and excludes alignment. Nearby untyped bytes and unrelated data are not inferred from proximity.

Run `python3 analysis/verify_cp8_data_map.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp8_data_map.py) verifies overlay bounds, static readers, exact data ranges and the independent byte formulas. `--ranges` prints the annotated file intervals. No device, network or firmware execution is required.

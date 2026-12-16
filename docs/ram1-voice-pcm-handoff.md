# Call PCM handoff into the RAM1 voice process

English | [Русский](ram1-voice-pcm-handoff.ru.md) · [Capture adapter](main-voice-pcm-adapter.md) · [RAM1 wrapper](ram1-audio.md) · [CP0 process](cp0-voice-frame-dispatch.md) · [XIP interface rows](xip-voice-graph-interface.md)

In **1.1.0.90** the direct call path passes four near-input pointers, one far-input pointer and one output pointer to the voice process in **three pointer vectors**. Its five PCM planes map to logical stream keys in the order **1, 2, 0, 0x0101, 0x0200**, not in the order of the converter's ports. The far-input role is a software interface role; this pass does not identify physical microphones or the electrical or acoustic source of the far-input signal.

See also: [Voice workspace and overlapping STFT copies](ram1-voice-work-and-overlap-copy.md).

## Four packed capture lanes become five planes

Use A, B, C and D for the four signed-16 positions in each interleaved group **after** the optional local rate conversion. At `0x0c0ffcd0..0x0c0ffcf6` the reader advances eight bytes per group, compacts A/B/C in place with a six-byte group stride and writes D to a two-byte-stride scratch buffer. The buffer pointer is loaded from `0x200fe6fc` at `0x0c0ffcc2`. On the checked setup at `0x0c10035c..0x0c10036c` that slot is assigned the returned working-buffer pointer; it is not the literal address of the fixed D plane. The resulting compacted count is three times the group's count. Neither the split nor the copies below scale or mix the samples.

The direct adapter `0x0c1001a0` divides the compacted halfword count by three to obtain N. At `0x0c1001c4..0x0c1001d0` it takes only the first halfword of each four-byte pair at `0x200d12d0` and stages it at `0x200ff31c`. This fifth sequence, E, contains the upper half of **producer word 1** (the second word of the original group), as shown by the separate [16 kHz capture callback](main-voice-pcm-adapter.md#producer-two-32-bit-words-become-two-16-bit-values). The adapter then reads A/B/C from the six-byte groups and reads E and D from their contiguous staging areas at `0x0c1001ea..0x0c100216`. Each fixed plane advances by two bytes per sample.

| Sequence | Fixed PCM plane | Vector position | Graph key (domain 0) |
| --- | --- | --- | --- |
| A, capture position 0 | `0x200fe904` | near[0] | `0x0001` |
| B, capture position 1 | `0x200fe704` | near[1] | `0x0002` |
| C, capture position 2 | `0x200fef04` | near[2] | `0x0000` |
| E, first halfword of the separate pair source | `0x200ff104` | near[3] | `0x0101` |
| D, capture position 3 | `0x200fed04` | far[0] | `0x0200` |

For example, packed groups (10,20,30,40) and (11,21,31,41) and separate pairs (70,700), (71,701) give near=[[10,11],[20,21],[30,31],[70,71]] and far=[[40,41]]. At the checked 16 kHz, 15 ms setup, N=240: the four-lane input after rate conversion is 1,920 bytes, the compacted three-lane stream is 1,440 bytes, and each planar input is 480 bytes. These are counts at different stages, not six simultaneously allocated blocks of those sizes or a capture measurement.

## The vectors at the process call

Before `0x0c100246` the adapter copies four words from the existing near-pointer array at file `0x2060a0` into its stack at `0x0c100234..0x0c100236`. It writes one far pointer at `0x0c100232` and the output pointer `0x200feb04` at `0x0c100242`. The veneer `0x0c1b57a0` reaches `0x002b2f70` without changing the arguments. The wrapper reads the instance at `0x20101754` +0x0c and supplies the arguments below at its vtable +0x08 call (`0x002b2f88..0x002b2f8a`). The stored plugin table starts at file `0x242d88`; its +0x08 word `0x00207699` names the CP0 process entry, distinct from its +0x0c slot. The size argument is a sample count, not a byte count.

| At the direct adapter call | At the RAM1 vtable call |
| --- | --- |
| r0 = &near[0] | r0 = instance |
| r1 = &far[0] | r1 = &near[0] |
| r2 = &out[0] | r2 = &far[0] |
| r3 = N | r3 = &out[0]; first stack argument = N |

The [CP0 process](cp0-voice-frame-dispatch.md) preserves the four near positions and appends the single far pointer at `0x002076d4..0x002076e8`. The [external XIP input rows](xip-voice-graph-interface.md) at file `0x2070c4` assign the five keys in that order. Joining these keys to the converter's rows, rather than matching by index, gives it the order **C, A, B, E, D**. This link does not identify microphones from the key numbers.

The direct adapter copies `2 × N` bytes from out[0] back to the beginning of its compacted input buffer at `0x0c10024a..0x0c100250` and stores N through the caller's sample-count pointer. It does not test the process status between that call and the copy. A separate local branch at `0x0c100266..0x0c10026c` copies C instead and returns the same count. The graph’s internal float output row is distinct from this halfword API buffer; see the [separate final PCM conversion](xip-voice-process-order.md).

## Literal evidence

These half-open file spans add 48 data bytes; the external ingress table, initialized near-pointer array and RAM1 process-context literal are cross-referenced, not retyped.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0e7e58,0x0e7e5c)` | Address of the scratch-pointer cell loaded by the A/B/C/D splitter. |
| `[0x0e8274,0x0e828c)` | Reciprocal constant for the count, the E staging pointer, fixed E and D plane pointers, near-vector address and C plane pointer. |
| `[0x0e8290,0x0e829c)` | Fixed A, B and output plane pointers. |
| `[0x0e8448,0x0e844c)` | Address of the same scratch-pointer cell used by setup. |
| `[0x19d7ac,0x19d7b0)` | Odd pointer `0x002b2f71` loaded by the process veneer. |

**Reproduce:** `python3 -B analysis/verify_ram1_voice_pcm_handoff.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_ram1_voice_pcm_handoff.py) pins the stock image, static copies, ABI, key order and synthetic layout without running the firmware or touching hardware.

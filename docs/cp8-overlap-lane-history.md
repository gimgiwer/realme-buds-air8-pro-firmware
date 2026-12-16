# CP8 overlap history: one bound pointer, separate lane rows

English | [Русский](cp8-overlap-lane-history.ru.md) · [Overlap arithmetic](cp8-overlap-reconstruction.md) · [Quantized PCM join](cp8-quantized-pcm-lane-join.md) · [Byte-fill shim](ram1-utilities.md)

The checked CP8 synthesis path reads one history pointer at a time. The ordinary lane loop rebinds that pointer before each call, so two lanes use separate sample rows even though they share a pointer record and a synthesis object. This distinction can be checked without examining the upstream data.

## Allocation and local geometry

For the selected case, use rate 48,000, selector 50, and two lanes. The setup path at `0x00204986` supplies 20 to the overlap-count calculation. The stores at `0x00204958` and `0x00204964` give W = 96 and P = 240, respectively, by dividing their integer products by 10,000. The separate arena calculation at `0x00208c52..0x00208c5e` reduces the original rate by 500 for this selector, also giving 96. This number is saved in the slot-three record at arena B+0x88 at `0x00208bee`; the setup reads that record and saves its value at outer `+0x0c` at `0x00204892..0x0020489c`. The lane loop later multiplies that count by four at `0x00205f74` and `0x00205f92`.

Let B be the start of an aligned, newly made arena for this case. The constructor derives 11,504 bytes and calls the existing byte-fill shim with zero at `0x00208b46..0x00208b64`, before writing its pointer slots. The two pointers themselves are separate from the samples.

| Part | Address relative to B | Checked use |
|---|---:|---|
| Slot 16 value | `0x1970` | Pointer-record address written at `0x00208b7c`; the record's first word is rebound per lane. |
| Slot 17 value | `0x1978` | History bank start, eight bytes after the record address, written at `0x00208be0`. |
| Lane 0 history samples | `0x1978` | First 384-byte row. |
| Lane 1 history samples | `0x1af8` | Second 384-byte row, not a second synthesis object. |

The initial clear covers both rows in this geometry. The rebinding store does not clear a row. These relative offsets describe this checked construction, not a universal or absolute address.

## Binding and using one row at a time

The slot getter at `0x00208c70` reads a pointer-sized word from the indexed workspace slot. The setup at `0x00204a02..0x00204a12` reads slot 16 and installs it at synthesis object `+0x24`. The lane wrapper loads that same synthesis object from outer `+0x180` at `0x00205f48`. On the normal processed-lane branch, it reads slot 17 and adds the running history offset at `0x00205fb2..0x00205fbe`; the store at `0x00205fc4` replaces only the pointer record's first word. The ordinary call from `0x002060a6` passes through the local worker to synthesis at `0x002058d6`. Synthesis reads the newly bound value at `0x002073b4..0x002073bc`. The wrapper advances the history offset at `0x002060b4` and independently advances the output cursor at `0x002060b8`.

```c
*pointer_record = history_bank + lane * pitch_bytes;
H = *pointer_record;              // selected 96 signed words
Y = overlap(T, H, window);        // uses the old H for the first W outputs
H[0:W] = T[L+P:L+P+W];            // writes back into the same row
```

Here L = 72. At `0x00207d4c..0x00207d68` the bulk writeback stores those words to the history destination, not back to the pointer record. The report follows the processed path and does not infer scheduling, skipped-lane policy, or how the upstream inputs are formed.

## Two-block host control

Two different synthetic transform rows per block and a synthetic rising integer window exercise just the local overlap, with the arena initially zero. The checker compares all 240 words of each output and all 96 of each final history, and checks two deliberately wrong address/lifetime choices.

| Output | First word | Word 95 | Wrong shared row: changed words | Wrong reset before block 2: changed words |
|---|---:|---:|---:|---:|
| Block 1, lane 0 | 487 | 110949 | 0 | 0 |
| Block 1, lane 1 | -1432 | -329920 | 96 | 0 |
| Block 2, lane 0 | -146379 | 103812 | 96 | 96 |
| Block 2, lane 1 | 442092 | -308479 | 96 | 96 |

Only the overlapped prefix differs in these controls. The examples do not use stock window coefficients, run firmware, or measure playback.

## Checked file spans

| Half-open unpacked span | Evidence |
|---|---|
| `[0x04196c,0x041970)` | Arena multiplier `0x68db8bad`, directly loaded at `0x002089e2` and `0x00208a94`; signed high-word arithmetic supplies the relevant divisions by 10,000 and 20,000. |
| `[0x041974,0x041978)` | Multiplier `0x10624dd3`, directly loaded at `0x00208c52`; the selected shift gives the rate divided by 500. |

These are eight newly typed data bytes. The intervening word is not included. The separate setup multiplier at `0x03d768` is reused as evidence; no code roots are added.

```sh
python3 -B analysis/verify_cp8_overlap_lane_history.py unpacked.bin
```

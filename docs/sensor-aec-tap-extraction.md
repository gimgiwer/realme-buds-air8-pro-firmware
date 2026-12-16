# Sensor AEC: local time-domain tap extraction

[Русская версия](sensor-aec-tap-extraction.ru.md)

The 1.1.0.90 Sensor Hub can turn the learned packed spectral weights of the first [AEC training model](sensor-aec.md) into a short time-domain tap vector. The routine applies a real inverse transform separately for each partition, copies only a prefix and reuses its inverse workspace. This trace stops at local FIR buffers; it does not prove a bank write or identify a physical input.

See also: [Sensor real FFT input and output layouts](sensor-real-fft-forward-layout.md).

See also: [Echo cancellation: weights for filter partitions](sensor-aec-partition-weights.md).

## Partition geometry and the observed call

The FIR stage-3 path checks that the saved stage at `0x004c47b4..0x004c47ba` is 2 and that the local byte at `FIR+0x1c2` is zero. It passes the transfer-function object and the destination from `FIR+0x184` at `0x004c47c2..0x004c47ca`. The bridge `0x004c1a98` selects only the first model pointer at object `+0x2c` and tail-branches to `0x0054e9e4`.

For core object A, let L be the frame length from `A+0x10`, P the partition count from `A+0x14` and N the real transform length from `A+0x18`. The traced trainer calls its constructor with P=1 at `0x004c1708..0x004c170e`, with L=240 and N=512 as in the [workspace layout](sensor-event-aec-workspaces.md). In the general ordinary loop the weight bank is the pointer at `A+0x40`. At `0x0054ea2c..0x0054ea3a` its source advances by **p×N words**, while `0x0054ea24` advances the output by **L words** per partition. The two pointers loaded at `0x0054ea32` supply the inverse context from `A+0x98` and the same N-word output scratch from `A+0x9c` for all partitions. The copy loop at `0x0054ea4c..0x0054ea8c` takes the beginning of that scratch; a short remainder path handles L not divisible by four. For L=240 there are 60 complete groups and no tail.

```c
for (p = 0; p < P; ++p) {
    real_inverse(transform, weights + p*N, scratch);
    copy_words(dst + p*L, scratch, L);
}
```

This is P blocks of L taps, not all P×N inverse values or an overlap-summed stream.

## Endpoint movement and the inverse scale

At `0x0054bf64..0x0054bf6c` the constructor passes N and flag **1** to `0x0054f394`, then stores the transform object at `A+0x98`. The inverse wrapper `0x0054f4e0` sees that saved flag at object `+0x28`. It copies DC word 0 and Nyquist word N−1 to its work array at positions 0 and 1 (`0x0054f4ee..0x0054f4fe`), then shifts the other packed words one place right while preserving their order (`0x0054f534..0x0054f588`). For N=512 the latter part is 510 words: 127 groups of four and two tail words. This work array is the buffer at transform object `+4`, not the caller's output scratch.

The real-size selector at `0x00541094` reads the 512-size entry at `0x005410aa`, an odd pointer `0x005400fd` to `0x005400fc`. This initializer writes 256 as the complex length at `0x0054010a` and 512 as the real length at `0x00540110`, and loads the already mapped [complex descriptor and real split table](sensor-tables.md). The inverse tail enters `0x00540fbc` with flag 1. Its real preprocessor `0x00540f18` writes **0.5×(DC+Nyquist)** and **0.5×(DC−Nyquist)** for the first complex input. The complex inverse branch negates the imaginary inputs at `0x00540e3c..0x00540e4c`, calls the size-specific kernel and uses **1/256** at `0x00540dd6..0x00540e0a`, multiplying the real outputs and negating the imaginary outputs as part of the final scale. This is the normalized real inverse; neither the half factor nor the final complex scale is an extra 1/512 applied afterward.

In a synthetic endpoint-only spectrum with DC=512 and Nyquist=256, the real merge creates (384,128) at complex bin zero. With all other bins zero, the ideal normalized output alternates 1.5 and 0.5. If a synthetic second partition starts N words later with DC=−256 and Nyquist=512, its ideal output alternates 0.5 and −1.5. Copying the first 240 outputs of each yields two contiguous 240-tap vectors, not two 512-word output records. This is an offline endpoint exercise, not learned data or a bit-exact replay of the full transform.

## Two local orders

The observed stage passes the extracted prefix to `0x004c5f24` at `0x004c47d4`. Its call at `0x004c5f34` copies 240 words in their original order to the array pointed to by `FIR+0x84`. The other loop walks the source starting at index 239 (`0x004c5f42`), descends in 24-word groups and stores the opposite order at `FIR+0x88` (`0x004c5f38..0x004c6008`). The reversals do not change the numeric values. Both arrays are in the local FIR context and distinct from the separate 160-tap processing path.

## Checked file spans

| Unpacked range | Bytes | Direct reader and meaning |
|---|---:|---|
| `[0x1c8fcc,0x1c8fd0)` | 4 | `0x00540108` reads complex descriptor pointer `0x2030076c`. |
| `[0x1c8fd0,0x1c8fd4)` | 4 | `0x0054011c` reads real split/merge table pointer `0x20301b8c`. |
| `[0x1c9f58,0x1c9f5c)` | 4 | `0x005410aa` reads the 512-size Thumb initializer pointer `0x005400fd`. |

Only the three operands add data (12 bytes); the coefficient tables they reference were already mapped. The independently linked initializer root adds 46 Thumb-candidate bytes at `[0x1c8f9c,0x1c8fca)` without typing adjacent alignment or descriptor bytes. The [offline checker](../analysis/verify_sensor_aec_tap_extraction.py) checks the addresses, instructions, ordered endpoint packing and synthetic partition examples without running any target code.

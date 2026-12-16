# Main MCU: local call playback and silence

English | [Русский](main-call-playback-readiness.ru.md) · [Call audio](call-audio.md) · [Playback gain](main-call-gain-processing.md) · [Final PCM output](main-call-pcm-output.md)

The local call playback worker in **1.1.0.90** requests a zero-fill if the call-audio ready byte is zero. In the checked one-channel setup this covers the selected half-buffer. It does this before the outer playback callback checks its output hook or expands mono to two lanes.

## The not-ready branch

At the call from `0x0c1a7f9a` into `0x0c0ffb68`, `r2` holds the selected PCM half-buffer pointer and `r3` holds `(full_bytes / channels) >> 1`. Here `full_bytes` is the stored playback buffer size in bytes and `channels` is the playback channel byte. The ready check at `0x0c0ffb6e..0x0c0ffb74` tests the byte loaded from `0x200fe2f0`; any nonzero value takes the ready path.

```c
if (ready == 0) {
    byte_fill(half, 0, (full_bytes / channels) >> 1);
    return 0;
}
```

The branch at `0x0c0ffc14..0x0c0ffc22` calls `0x0c1b5ce0` with `(half, 0, mono_bytes)` and returns zero independently of the fill helper return value. The veneer keeps its arguments and branches to the [RAM1 byte-fill shim](ram1-utilities.md#memory-and-flash-support) at `0x002b028c`. With the checked one-channel setup this clears the full selected half. For two channels it clears half the bytes of that half; the outer callback conditionally duplicates the mono words only when the hook is null. An installed hook is outside this proof. The worker does not call the local widen or EQ path on the not-ready branch. The outer callback still returns its own incoming byte count, not the worker status.

Initialization writes 1 to this byte at `0x0c0fffe2`, after the codec initializer returns. The teardown tail at `0x0c100174..0x0c100178` clears the same byte. The adjacent `0x0c0ffb34` routine writes to a different byte, `0x200fe320`. Its writes are gated by the nonzero byte read from `0x2013bf89`; it stores 1 for a zero argument and 0 for a nonzero argument. Those stores do not target the playback ready byte. This does not assign a physical or UI meaning to that separate state.

## The ready branch

The worker loads a separate sample count from `0x200fe2fc`; this is not the fill length. It passes the staged PCM source, output half and sample count to `0x0c0e109c` at `0x0c0ffbde`. The unrolled loop and remainder path process from the end, sign-extend each halfword, shift left by eight and store one 32-bit word per input sample. For example, `-1` becomes `-256`. When both reads of the first resampler context see null, the worker uses the output half as both source and destination; the backwards order permits this in-place expansion.

When the first resampler context at `0x200fe330` is non-null at its use site, the call at `0x0c0ffbc0` passes intermediate PCM as source and the output half as destination. The worker scales the sample count with `(count * intermediate_rate) / codec_rate` using the low 32 bits of the product and signed division at `0x0c0ffbcc..0x0c0ffbd8`. The positive nominal rates are read from `0x200fe304` and `0x200fe2f4`. After widening, the wrapper at `0x0c100510` receives the output and a pointer to the current count. If the second resampler context at `0x200fe338` is present and the local playback rate at `0x200fe314` is at least the intermediate rate, the call at `0x0c0ffc02` supplies the output half as both source and destination. The source of encoded input, indirect decoder internals, and behaviour of a live hook are outside this trace.

## Byte evidence

| Unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x0e7b64, 0x0e7b68)` | 4 | Separate state address |
| `[0x0e7c2c, 0x0e7c30)` | 4 | Playback ready byte address |
| `[0x0e7c30, 0x0e7c3c)` | 12 | Sample count, first resampler context and scratch pointer addresses |
| `[0x0e7c44, 0x0e7c54)` | 16 | Intermediate rate, codec rate, second context and playback rate addresses |
| `[0x0e80fc, 0x0e8100)` | 4 | Initialization ready byte address |
| `[0x0e819c, 0x0e81a0)` | 4 | Teardown ready byte address |
| `[0x19dcec, 0x19dcf0)` | 4 | Odd Thumb pointer in the byte-fill veneer |

Run `python3 -B analysis/verify_main_call_playback_readiness.py unpacked.bin` with Capstone 5. The checker reads the pinned image and verifies instruction operands and seven disjoint literal spans totaling 48 bytes. Neither the firmware nor a device is run.

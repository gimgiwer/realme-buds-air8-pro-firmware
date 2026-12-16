# Main XIP: the one-row playback EQ reference preset

[Русский](xip-playback-eq-reference-preset.ru.md) · [Preset selection and installation](eq-installation.md) · [Six-band overlay](xip-playback-six-band-overlay.md) · [Coefficient compiler](eq-coefficients.md)

Stock 1.1.0.90 has a separate reference parameter block for a conditional playback EQ path. It has room for 40 rows, but declares **one**. In the reference route the secondary input always comes from this block, while an optional local result can still replace the primary input. This is not a general playback bypass or a count of bands exposed to the user.

## Which two sources are passed to the compiler

The ordinary wrapper at `0x0c1a8450` supplies request kind 2 and forwards the selector to `0x0c1a83e4`. The latter stores the low selector byte at `0x200ce1aa`, reads the separate flag at `0x2013bf3c` and branches at `0x0c1a83f4`. The short setter at `0x0c1a83d8` also references that flag; the reason or conditions for changing it are outside this trace.

- **Zero flag:** the call at `0x0c1a8422` builds the ordinary primary and secondary inputs at `0x2013bf9c` and `0x2013c228`, carrying the original selector to the builder. The builder contains the optional six-band and compensation appends.
- **Nonzero flag:** the load at `0x0c1a83f6` supplies the flash reference `0x2c223aa4` for both initial pointers instead of calling the builder. This branch does not run those optional appends.

In either case, `0x0c1a83fe` calls the same local helper with arguments 1 and 0. The comparison and conditional moves at `0x0c1a8408..0x0c1a840e` use a non-null result only for the primary pointer. A zero result keeps the initial primary pointer, and the secondary pointer is unaffected. The sources and later compiler behavior can therefore differ even when the flag selects the reference route.

```c
A = use_reference ? reference : built_primary;
B = use_reference ? reference : built_secondary;
P = local_primary_result(1, 0);
compile_pair(P != NULL ? P : A, B);
```

The pair passes through `0x0c1a39b0` to `0x0c1a38c0`. The latter copies exactly 652 bytes of the primary into local stack space at `0x0c1a38d6..0x0c1a38de`. The primary can take the already documented local merge before the compiler call at `0x0c1a390c`; the secondary is passed directly to the second compiler call at `0x0c1a3920`. The source selection does not prove that the later installer accepts a request.

## What the linked block contains

| Offset from the reference block | Stock bytes interpreted as the ordinary parameter format |
| --- | --- |
| `+0x00`, `+0x04` | Both binary32 header gain inputs are 0. |
| `+0x08` | A 32-bit count of 1. |
| `+0x0c..+0x1b` | One type-1 row: gain 0.0, frequency argument 1,000, Q-like field `0x3f333333` (about 0.7). |
| `+0x1c..+0x28b` | 39 remaining 16-byte slots. Every stored byte is zero. |

The primary copy accounts for the complete 652-byte block (12 + 40 × 16). The compiler instead reads the declared count at `0x0c0ad956` and advances its parameter pointer by 16 per selected row at `0x0c0adb76`. The zero-filled tail comes along in the primary copy but is not a set of active sections. The next flash byte lies outside this record.

In isolation, a type-1 row with zero gain has unity transfer in ideal arithmetic. That does not determine the combined playback path. The compiler calls the local byte getter at `0x0c0ad95e` and selects a header adjustment of 0.0 when the result is zero or 5.0 otherwise at `0x0c0ad968..0x0c0ad972`. For each stored header input h it evaluates 10^((h + adjustment)/20) at `0x0c0ad976..0x0c0ad99e`. Thus zero stored header gains do not prove that the compiler always uses unity, even before an optional primary merge. This is separate from the zero additions in the merge helper itself.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x06684c,0x066850)` | Literal base pointer for the local header adjustment getter. |
| `[0x1903e0,0x1903e4)` | Local flag pointer in the setter. |
| `[0x190434,0x190448)` | Selector cache, flag, reference pointer and two generated working pointers. |
| `[0x20baa4,0x20bd30)` | Exactly one 652-byte reference block. |

These ranges add 680 typed data bytes. The scoped terminal call at `0x0c1a8430` reaches the already verified non-returning veneer `0x0c1b60c0`. Stopping that fallthrough removes two false instruction-candidate bytes at the beginning of the referenced pointer pool. There are no new code roots or claims about adjacent records. Run `python3 -B analysis/verify_xip_playback_eq_reference_preset.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_eq_reference_preset.py) verifies the stock digest, pointer handoff, exact 652 bytes and local arithmetic witnesses without executing firmware.

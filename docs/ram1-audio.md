# Main RAM1: voice teardown and system timebase

English | [Русский](ram1-audio.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Verified data and entry points within unpacked file range `0x0048b8..0x00b5a8` of firmware **1.1.0.90**. The first Main RAM1 byte is at file `0x0020b0`; its instruction and load views start at `0x002b0200` and `0x200b0200`. Add `0x1fe00000` to an instruction-side address to obtain the static walker's load-view address. File spans are half-open. The firmware was not executed.

See also: [RAM1 voice DSP helpers](ram1-voice-dsp.md).

See also: [Boot clock request: voting and expiry](xip-boot-clock-request.md).

## Elevoc voice lifecycle

| Ordinary XIP call → veneer → RAM1 instruction-side entry | Observed behavior |
|---|---|
| `0x0c1003ac` → `0x0c1b5b80` → `0x002b2e60` | Looks up the named module `eve_plugin_xtm_ecns_dc` and calls the initializer at `0x002b2c58`. When successful, the parameter loop advances by 12-byte records and calls the vtable's `+0x10` slot at `0x002b2ede`; the diagnostics identify this path as parameter setup. |
| `0x0c100246` → `0x0c1b57a0` → `0x002b2f70` | Loads the core instance from the shared context at `0x20101754 + 0x0c` and calls its vtable's `+0x08` slot at `0x002b2f8a`. This is the process path described in the [call-audio audit](call-audio.md). |
| `0x0c10049c` → `0x0c1b5fb0` → `0x002b2f94` | Checks the instance and its vtable for null before calling slot `+0x1c` at `0x002b2fa2`. It then uses the halfword count at context `+0x20` to walk a pointer array starting at `0x20101764`. A nonnull slot is passed to the audio release routine at `0x0c1a33f4` through the RAM branch/veneer pair `0x002b3020` / `0x002b78f0`; the slot is cleared at `0x002b2fba`. |

The close wrapper does not itself clear the core-handle field or the halfword count; the indirect release routine's own writes were not inferred. The three vtable slots establish different roles in the inspected lifecycle, not whether the application takes this path on every call.

## Two counters, distinct read checks

| XIP veneer → RAM1 entry | Source and behavior |
|---|---|
| `0x0c1b6290` → `0x002b6f94` | Samples `0x40084004` twice, requires the first value to be between the second value and second plus **1**, then returns the negated second value modulo the word width. The voice worker reads this source at `0x0c100fd2` and saves the result in a queued record. |
| `0x0c1b6000` → `0x002b6fbc` | Same read-pair structure at `0x40003004`, but the accepted difference is up to **20**, not 1. |
| `0x0c1b55a0` → `0x002b6fe4` | Waits on the first counter until elapsed count reaches the supplied threshold. A board path first obtains that threshold from a conversion helper at `0x0c07f31c`, then calls the wait veneer at `0x0c07f320`. |
| `0x0c1b5c50` → `0x002b7034` | Separately waits on the second counter, deriving the comparison threshold from the clock query `0x002b6e88` and multiply-high operations. It does not use a queued RTOS timer. |

Both read helpers save and restore BASEPRI around the read pair. No synchronization between the two counters, clock rate in a live session, or measured wall time is assumed.

## Conversion helpers and initial rates

The stored words at file `0x00b598..0x00b5a0` initialize `0x200b96e8` to **24,000,000** and `0x200b96ec` to **16,000**. The getter at `0x002b6e7c` returns the first value; `0x002b6e88` returns that value shifted right by two. The getter at `0x002b7288` reads the second word and is used by kernel timing setup at `0x0c1af262`. These are initialized values rather than runtime measurements.

For positive ordinary input ranges, using **f** for the second rate word:

| RAM1 entry | Observed integer conversion |
|---|---|
| `0x002b7294` | Milliseconds **t** to system ticks: `(t*f+999)//1000`. Above the input threshold it uses a wider multiply/divide path. |
| `0x002b72dc` | For microseconds **t**, first compute `q=(t*f)//1000`, then `n=(q+999)//1000`; increment **n** by one if the computed result is 0 or 1. The intermediate floor is part of the implementation. |
| `0x002b7344` | System ticks **n** to milliseconds, rounded by adding half the rate before division: `(1000*n+f//2)//f`. |

This is a distinct conversion and wait layer, not a reinterpretation of the [1000 Hz RTOS tick configuration](rtos-threads.md).

## Scope and reproducibility

The machine-readable `DATA` manifest in the checker lists **24** disjoint spans totaling **495 bytes**: 13 literal pools, 10 individually referenced NUL-terminated voice strings, and the two-word initial rate pair. Representative boundaries are the init literals `0x004de4..0x004e20`, release literals `0x004e80..0x004e90`, and the separately consumed timing multiplier pool `0x008f54..0x008f60`. The `ROOTS` manifest lists 13 entries in the load view. It establishes candidate-walk seeds, not a full inventory of executable instructions or live functions.

```sh
python3 analysis/verify_ram1_audio.py unpacked.bin
```

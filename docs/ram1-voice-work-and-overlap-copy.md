# Main RAM1: voice workspace tracking, work status and STFT history copy

English | [Русский](ram1-voice-work-and-overlap-copy.ru.md) · [Workspace size](voice-workspace-sizing.md) · [Voice teardown](ram1-audio.md) · [Synthesis overlap](xip-stft-synthesis-lanes.md)

This static pass follows three ordinary paths in **1.1.0.90**. It distinguishes the workspace pointer handed back during setup, the status returned by the CP voice work wrapper, and the direction of the sample history copy. RAM1 code is shown in its instruction alias, with file `0x0020b0` mapping to `0x002b0200`.

## Where the two workspace requests are recorded

Setup loads the Thumb callback pointer `0x002b2ae9` at `0x002b2cfa` and stores it in the working format record at +8 (`0x002b2cfe`). The nominal XIP caller `0x0c107be0..0x0c107be6` passes selector `0x23` and an 8-byte request. The nominal CP caller `0x002079d0..0x002079e0` passes selector `0x24` and an 8-byte request. In the nonzero-length branch, `0x002b2af4..0x002b2afc` subtracts `0x23`, checks that the index is at most `0x20`, and uses a relative byte table. Only its first two entries are in scope. Both bytes are `0x2f`, so both selectors resolve to `0x002b2b5e`. No extent or behavior is assigned to other cases here.

After the length comparison with 8, `0x002b2b62..0x002b2b7c` forwards request word 0 as a **byte count** and stores the returned pointer in request word 1. The next steps distinguish this from a private retained copy of that pointer. At `0x002b2b7e..0x002b2b88`, if the old halfword at context `0x20101754` +`0x20` is **n**, the callback advances it to **n+1** and records the same pointer at context +`0x10` + **4n**. The callback then returns zero (`0x002b2b8e..0x002b2b90`). The lower allocator is not part of this trace; the zero is the wrapper's return, not a byte count.

The [teardown loop](ram1-audio.md#elevoc-voice-lifecycle) reads the same halfword and iterates through the recorded pointers from context +`0x10`. It skips null entries; for other entries it applies the release function and clears the slot (`0x002b2fa4..0x002b2fc0`). These are two views of the same workspace tracking list, not two allocations per request.

## What the resident voice work wrapper returns

The resident callback at `0x00200a56` calls `0x002b2fe0`. Setup stores a boolean in context +6 based on whether the resolved descriptor's +`0x0c` word is nonzero (`0x002b2cac..0x002b2cba`). The work wrapper reads that halfword first. When it is zero, the wrapper returns the literal **`0x80000100`**. Otherwise it checks the instance pointer at context +`0x0c`, the instance's method-table pointer, and the method-table's +`0x0c` entry. If any of those three is absent it returns **`0x80000010`**. These are the words actually returned; no symbolic error names are assigned.

With all checks satisfied, `0x002b2ff4` calls the [`co_process` slot](cp0-voice-frame-dispatch.md), then `0x002b2ff6` replaces its return value with zero. The following resident instruction calls the timing helper and the later subtraction uses elapsed ticks, not the work return value (`0x00200a5a..0x00200a62`). Thus zero at the wrapper boundary does not itself report a decoded frame, valid PCM, or DSP success.

## Why the history shift is overlap-safe

The ordinary analysis and synthesis hops call `0x0c1b56b0` at `0x0c108582` and `0x0c1085f8`. The veneer uses its stored Thumb pointer `0x002b3019`, then RAM1 `0x002b3018` tail-branches to the RAM2 byte-copy body at `0x002bcdec`. This is not the [separate PCM copy shim](ram1-utilities.md#memory-and-flash-support).

For a valid in-buffer source offset **s**, destination offset **d** and byte count **n**, the body chooses backward copy only for **s < d < s+n** (`0x002bcdec..0x002bcdfa`), so overlapping destination writes do not replace unread source bytes. The backwards loop starts from both end pointers and pre-decrements them; otherwise the forward loop copies increasing byte addresses. Both loops stop after n bytes (`0x002bce02..0x002bce1e`), including no stores for n=0. In the STFT paths, **d** is the start of the buffer, **s=d+4H** for hop H and **n=4H**, so either shift uses the forward branch. For the nominal H=240 this moves **960 bytes**. It is not the separately applied window or an extra output hop.

A synthetic four-byte move in the eight-byte buffer `ABCDEFGH` gives `CDEFEFGH` for (d,s)=(0,2), and `ABABCDGH` for (2,0). Those direction checks are host examples, not headset measurements.

## Checked file spans

The four rows add **22 typed bytes**. The previous STFT veneer literal remains in its existing annotation; the RAM2 target was already an instruction candidate.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0049b0, 0x0049b2)` | Relative entries for the two workspace selectors only. |
| `[0x004aec, 0x004af0)` | Workspace tracking context pointer. |
| `[0x004cc4, 0x004cc8)` | Setup's Thumb workspace callback pointer. |
| `[0x004eb4, 0x004ec0)` | Work-wrapper context pointer and two return words. |

Run `python3 -B analysis/verify_ram1_voice_work_and_overlap_copy.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram1_voice_work_and_overlap_copy.py) pins the code and data, then checks the copy directions with synthetic host examples without executing firmware.

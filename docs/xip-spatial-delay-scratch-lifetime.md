# Spatial PCM: allocation and lifetime of the delay scratch buffers

English | [Русский](xip-spatial-delay-scratch-lifetime.ru.md) · [Two-block replay](xip-spatial-delay-block-replay.md) · [Separate FIR buffers](xip-spatial-fir-workspace-lifetime.md) · [Transition clears](xip-spatial-transition-clears.md)

The local spatial delay worker in stock **1.1.0.90** has three persistent scratch allocations for its first argument set and three more for an optional second set. These allocations store input prefixes and appends; they are not the six feedback rings, the four-word IIR history, or the FIR staging and state.

## Request sizes and pointer slots

The constructor calls the same zero-initializing helper three times at `0x0c0df386`, `0x0c0df396` and `0x0c0df3a6`. Arguments 4 and `0x468` are multiplied by the helper at `0x0c0ddf14`; it zeroes that byte count at `0x0c0ddf2e` before returning the pointer. Thus each request is **1,128 words, 4,512 bytes**, and three requests are **13,536 bytes**. At `0x0c0df3b0` the constructor compares C+0x70 with **exactly 1**. On equality, `0x0c0df470`, `0x0c0df480` and `0x0c0df490` issue the same three requests for the second set; the six requests total **27,072 bytes**, excluding other buffers and allocator overhead. The checked constructor path reached by A2DP sets mode 0.

The corresponding IIR state pointers at C+0xb8 and, when allocated, C+0xbc are separate six-word, 24-byte requests at `0x0c0df2ee` and `0x0c0df42e`. At `0x0c0e0450..0x0c0e045c` and `0x0c0e04ae..0x0c0e04ba` the delay worker uses four of those words, at byte offsets 0, 4, 8 and 12; this does not establish a role for the other two within this worker.

## Which buffers the two calls actually pass

The caller sets the working block size to 128 at `0x0c0df800`. At `0x0c0df884..0x0c0df8a6` the first call passes the first set below; the worker reads the three scratch pointers from the caller's stack. At `0x0c0df8aa..0x0c0df8ae`, a **nonzero** mode can branch to the optional processing path. Call `0x0c0dfd3e` follows the setup at `0x0c0dfcee..0x0c0dfd3a` and uses the second set. The two input pointers are the same pair in the **opposite order** in that second call; the working mix, IIR state and three scratch pointers are separate. The working mix offset is 512 times the local 128-word block index in both calls.

| Role | First set | Optional second set |
| --- | --- | --- |
| Input A and input B | C+0xa8, C+0xac | C+0xac, C+0xa8 |
| Working mix base | C+0x80 | C+0x84 |
| IIR state | C+0xb8 | C+0xbc |
| Scratch 1, 2 and 3 | C+0x17c, C+0x180, C+0x184 | C+0x1e8, C+0x1ec, C+0x1f0 |

With the stock prefixes 115, 215 and 215 and this 128-word block, the exclusive extents for the three appends are **243, 343 and 343 words**, so their last indices are **242, 342 and 342**. The previously checked suffix copies read up to those same exclusive extents. These are the accessed prefix-plus-append lengths on this path, not the allocation sizes and not a claim about all other writers.

## Clearing and release

The [pending-on clear sequence](xip-spatial-transition-clears.md#which-buffers-the-tenth-on-visit-clears) passes the separate IIR state slots to its zero-fill helper, but not these six scratch pointers. Unlike allocation, that branch does not zero the three retained scratch prefixes. In ordinary processing they are rolled forward by the [suffix copies](xip-spatial-delay-prefilter.md).

The release routine frees the first trio in pointer-slot order at `0x0c0df538..0x0c0df54c`. When C+0x70 is nonzero at `0x0c0df552`, the optional teardown also frees the second trio in pointer-slot order at `0x0c0df5e8..0x0c0df5fc`. Each set's IIR pointer is released separately, before its three scratch pointers. The relevant FIR release call comes later, at `0x0c0df556` or `0x0c0df602`. These are separate lifetime steps, not an observed amount of live memory on a device.

The [verifier](../analysis/verify_xip_spatial_delay_scratch_lifetime.py) checks the pinned image, ordinary call sites and sizes; no firmware was executed and no new ranges or code roots are added.

```sh
python3 analysis/verify_xip_spatial_delay_scratch_lifetime.py unpacked.bin
```

# CP0 post-filter: bin arrays, run histories and direct workspace sizes

English | [Русский](cp0-postfilter-workspace-layout.ru.md) · [Owning voice module](cp0-voice-module-construction.md) · [Run smoothing](cp0-postfilter-run-smoothing.md) · [Run curves](cp0-postfilter-run-gain-curves.md)

Stock **1.1.0.90** slot 0 allocates separate bin-length arrays, run-length arrays and fixed four-word records for this post-filter. The following counts are direct allocation requests on the ordinary successful construction path, not a memory budget or a live measurement. The parameter storage is counted by size only; no configured values or opaque model data are read.

## Nominal geometry and the two allocators

The noise-suppression constructor calls `0x0020679c` at `0x00207186` and saves the returned child at its +`0xf0`. The child receives the bin count **N** in r1 and the local rate word in r2, and stores them at C+`0x00` and C+`0x04`. In the checked 257-bin path the code sets the run count **M=40** at C+`0x08` (`0x002067bc..0x002067c4`). Its separate 8,000-rate branch sets **M=32** at `0x002068b0..0x002068b4`; that branch does not in itself establish a specific N or show which configuration runs.

Each row below passes **8 as its alignment argument**. That is a request for the start alignment, not an assertion that all requested byte counts are multiples of 8. In particular the 108-byte parameter block and a 4×257-byte bin array are not multiples of 8. The local veneers `0x0020e120` and `0x0020e280` are the two already mapped allocation helpers; the table keeps their calls separate.

| Request class | Destination in C | Bytes per request | Helper |
| --- | --- | ---: | --- |
| Parent object | returned C | 104 | `0x0020e120` |
| Parameter storage | `+0x64` | 108 | `0x0020e120` |
| One bin-length array | `+0x2c` | 4×N | `0x0020e120` |
| Six other bin-length arrays | `+0x28`, `+0x1c`, `+0x20`, `+0x24`, `+0x3c`, `+0x40` | 4×N each | `0x0020e280` |
| Run history | `+0x18` | 4×M | `0x0020e120` |
| Three other run arrays | `+0x0c`, `+0x10`, `+0x14` | 4×M each | `0x0020e280` |
| Three fixed arrays | `+0x30`, `+0x34`, `+0x38` | 16 each | `0x0020e120` |

These are **16 requests**: two fixed object requests, seven bin arrays, four run arrays and three 16-byte arrays. Their sum is **260 + 28×N + 16×M bytes**. At the checked static 257/40 dimensions that is **8,096 requested bytes** before any allocator padding or overhead. It is not a single allocation and does not include the parent noise-suppression object's separate requests.

## What is separate and what is explicitly initialized

The fixed arrays are the [four-band measurement and history vectors](cp0-ratio-smoothing.md): +`0x30` and +`0x34` receive the two measured RMS arrays, and +`0x38` is the four-word retained state. The separate +`0x18` run history has **M** words instead. At the end of normal setup, two explicit zero calls fill `4×M` bytes through +`0x18` and 16 bytes through +`0x38` (`0x0020688a..0x0020689c`). This is not a claim that the other areas lack initialization elsewhere.

The bin-length arrays at +`0x28` and +`0x2c` support the [bin interpolation](cp0-band-gain-interpolation.md) and [later complex gain](cp0-complex-audio-gain.md). The independently sized run arrays hold the gathers and ratio work from the [run report](cp0-postfilter-run-smoothing.md). Their allocation sizes follow the local geometry instead of the PCM sample count. Neither the allocation sizes nor the two explicit clears identify the active audio path.

| Stock witness | Local evidence |
| --- | --- |
| `0x0020679c..0x002067d8`, `0x002068b0..0x002068b4` | Parent, geometry and parameter storage requests; distinct run-count setup. |
| `0x002067dc..0x00206880` | The three classes of arrays, their request sizes, and the receiving fields. |
| `0x0020688a..0x0020689c` | Distinct explicit zero calls for the M-word and four-word histories. |

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0239e0,0x0239e4)` | Existing diagnostic pointer `0x2001e25c`, read at `0x002068a4`. Its target is already typed. |
| `[0x023a5c,0x023a60)` | Static return word `0x80000010` loaded at `0x0020692e` by the separate configuration routine. |

These two directly read words add **8 typed bytes** without adding walker roots. The [read-only checker](../analysis/verify_cp0_postfilter_workspace_layout.py) pins the stock image and witnesses the allocation fields and sizes.

```sh
python3 analysis/verify_cp0_postfilter_workspace_layout.py unpacked.bin
```

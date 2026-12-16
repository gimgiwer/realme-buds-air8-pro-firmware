# Main MCU noise assist: setup, bands and result source

English | [Русский](xip-noise-assist-setup.ru.md) · [Existing counter consumer](main-anc-event-consumers.md#noise-threshold-and-counter) · [Assist rate dispatch](xip-assist-rate-dispatch.md) · [Shared configuration](init-peripherals.md)

Static evidence from **1.1.0.90**. The registration named `noise_adapt_anc` sets a shared configuration word and contributes a setup mask. A separate local noise worker produces the status and metric later read by the [counter callback](main-anc-event-consumers.md). These are MCU fields, not sensor-hub result offsets or evidence of an audible ANC mode change.

See also: [Noise thresholds, polling and weighted score](xip-noise-assist-score.md).

## Setup and two different flags

The registered pair at `0x241c48` resolves to first table `0x2c21d920` and second table `0x2c21d900`; registration passes the initialized pair address `0x200cbcc4` at `0x0c0f7bbe`. First-table +0 targets `0x0c0f7bac`, which calls the size-checked getter `0x0c0f70e8`, writes a 32-bit **1** to configuration offset +0x20 and returns **1**. The common setup caller ORs this bit-0 contribution into its mask and keeps the low 20 bits (`0x0c0f55e2..0x0c0f55f0`). This return is not the assist registry slot index, which is saved separately at `0x200f6cac` by `0x0c0f7bce..0x0c0f7bd4`.

First +4, second +4 and second +0x0c are null at the observed status, lifecycle and sum dispatches (`0x0c0f561a/0x0c0f5ab0/0x0c0f5654`). Second +0x10 returns 16,000 at `0x0c0f7b44`; second +0x1c targets the existing noise counter at `0x0c0f7b4c`. The external-to-worker **config +0x20** controls whether the main MCU runs its local analysis, while **result +0x84** is a later status word used by the counter. They are different buffers and do not have interchangeable meanings.

## When the band setup runs

The verified capture call at `0x0c0f6eb8..0x0c0f6ece` passes the shared configuration, rate **16,000** and processing length **120** to the constructor. This constructor selects a 256-point transform for length 120, stores rate and transform size at context `O+0x5f8/+0x608`, and passes them and the configuration subrecord starting at +0xe4 to the noise constructor at `0x0c1b4c24`. The noise constructor stores that subrecord pointer in worker `W+4` and calls `0x0c0e25bc` (`assist_noise_reset`) at `0x0c0e26a2`.

The config attach helper `0x0c0f70d6 → 0x0c0e21c4` separately installs the shared pointer at `O+0x5ec`. After the frame-length check, the next processing call with a pending pointer invokes the apply helper and clears the pointer (`0x0c0e22e0..0x0c0e2306`). If the **old local and incoming** +0x20 words differ, `0x0c0e2202..0x0c0e2208 → 0x0c0e22a4..0x0c0e22c2` copies 180 bytes from incoming [+0xe4,+0x198) to the same local offsets and calls the noise reset. This comparison checks inequality, not a rising edge. The common apply then copies all 1,516 configuration bytes and recomputes local flags (`0x0c0e2280..0x0c0e228e`); the recompute separately forces local +0x20 to 1 if local +0x30 is nonzero (`0x0c0e2066..0x0c0e2078`). Thus the setup write is not the only way the **local** gate can be set.

The reset copies the passed subrecord word +4 into `W+0x0c/+0x10`, clears `W+0x110/+0x118`, and clears 100 bytes at `W+0x90`. Its four bin values, however, come through the stored pointer at `W+4`. For the checked constructor source those floats are at shared configuration +0x17c/+0x180/+0x184/+0x188. It multiplies each by `f32(transform_size / rate)` and truncates toward zero to an unsigned integer at `0x0c0e25f4..0x0c0e2644`. For accepted finite frequencies it requires nondecreasing bins and a last bin no greater than half the first scalar, the **sample rate** in this caller (`0x0c0e2648..0x0c0e265a`). This is the literal compare, not a claim that the reset compares against half the **transform size**. On the accepted path it further sets the processing limits to `min(first_bin, 1)` and `max(last_bin, 32)` at `0x0c0e265c..0x0c0e2668`. The processing loop advances through both endpoints when the interval is nonempty (`0x0c0e2724..0x0c0e272a/0x0c0e279e..0x0c0e27a8`).

In the initialized configuration the +0x20 word is 0, the passed seed word at +0xe8 is 4, and the frequency words are **100, 400, 1000, 2000**. At the checked rate and size they give **1, 6, 16, 32**, with inclusive processing limits **1–32**. This calculation uses the pinned initialized words and constructor arguments. It does not claim that runtime configuration retains them. These existing bounded-opaque config witnesses at `[0x241c70,0x241c74)`, `[0x241d38,0x241d3c)` and `[0x241dcc,0x241ddc)` are decoded here but are not counted as new annotated spans.

## Where the counter inputs come from

On the processing path after the readiness gate at `0x0c0e2314`, when local +0x20 and the descriptor's first group count are nonzero (`0x0c0e23ae..0x0c0e23b2`), processing calls the local worker at `0x0c0e23d2 → 0x0c0e2708`. On the first iteration the worker comes from `O+0x6cc`. Immediately afterward, `0x0c0e23de..0x0c0e23e2` copies **its float word at +0x114** to `O+0x860`. The status word at `O+0x85c` is set to **1** only for return value 1 and otherwise cleared (`0x0c0e23dc/0x0c0e23ec/0x0c0e24ae`). The metric copy is not gated by that equality. This traces the provenance of both words, not the inner decision algorithm or physical lane.

The 224-byte result copy at `0x0c0e2324..0x0c0e232c` starts at `O+0x7d8`, making those words result +0x84/+0x88. The wrapper's copy at `0x0c0f7036..0x0c0f703c` writes them to `0x200f0f4c`. Registration under the name `anc` explicitly places this address in the result field of the pair at `0x200f1040` (`0x0c0f719a..0x0c0f71a6`); the existing lookup and callback at `0x0c0f7b50..0x0c0f7b5e` read the same pair and offsets. The writer emits internal status and a binary32 number; it does not switch an ANC mode.

## Half-open byte evidence

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0df0e4, 0x0df0e8)` | Shared configuration pointer read by the attach helper. |
| `[0x205904, 0x205908)` | Null second-table lifecycle slot. |
| `[0x20590c, 0x205914)` | Null second-table sum slot and nominal-rate callback. |
| `[0x20591c, 0x205928)` | Second-table result callback, then first-table setup and null status slots. |
| `[0x241c48, 0x241c50)` | Registered first and second table pointers. |

These five spans add **36 newly typed bytes**. The [checker](../analysis/verify_xip_noise_assist_setup.py) reads only the pinned image and runs arithmetic fixtures on the host.

```sh
python3 -B analysis/verify_xip_noise_assist_setup.py unpacked.bin
```

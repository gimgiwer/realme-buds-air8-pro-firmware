# Main playback: volume callback and PCM gain

English | [Русский](xip-playback-software-gain-route.ru.md) · [DAC1/DAC2 setup](xip-playback-dac-rate-paths.md) · [dB conversion](xip-playback-db-linear-gain.md) · [Gain ramp](xip-prompt-playback-fade.md)

In **1.1.0.90** the main codec volume wrapper can send a linear gain to a software callback. The callback updates a selected stream's **gain target**, not the PCM samples. A later buffer worker uses the stream's **current gain**. The second-DAC fixed-point gain setter is a different branch. The code does not establish a default playback path that multiplies both setters' results, or a measured total gain.

See also: [PCM gain across separate sample lanes](xip-pointer-array-pcm-gain.md).

See also: [Playback: primary and auxiliary gain slots](xip-playback-gain-handle-lifecycle.md).

## From codec volume to a stream target

The normal audio initialization at `0x0c1a499e..0x0c1a49a0` loads Thumb pointer `0x0c1a4731` and calls `0x0c09ddc0`. That short setter stores the pointer in `0x200d8d2c`. The main codec volume wrapper at `0x0c09c728` reads this same pointer slot. It can pass zero directly for the explicit mute state, or pass its converted base gain after the two extra factors and tail-call the pointer at `0x0c09c77c`. The nominal dB arithmetic and its mute sentinel are separate from this callback and are covered in the linked dB audit.

The callback at `0x0c1a4730` scans **five** playback role records from `0x201366d8`, stride `0x140`. It tests bit 1 of role byte +2 and checks the local device tag at +0x26 for **2** at `0x0c1a4734..0x0c1a4742`. It selects the **first** matching role, passes its stream index and direction 0 at `0x0c1a4750..0x0c1a4752`, and returns without a setter call if there is no match. The [checked music configuration](xip-playback-dac-rate-paths.md#which-branch-the-checked-music-path-requests) uses this tag; a tag-3 role is not selected by this callback.

Setter `0x0c1a3e54` uses a 48-byte state per direction, with stream stride 96 at `0x201364b4`. In direction 0 it saves the incoming base gain at +0x08 even if no target update is made. With enable byte +0x18 nonzero and the separate byte at +0x1a clear, it multiplies the base gain by the stored request factor at +0x0c, caps the result at +0x10, and passes the target and handle (+0x14) to `0x0c0e0c4c`. The target setter stores the accepted value at +0x1c of its handle record (`0x0c0e0c78`); it does not immediately overwrite the current gain at +0x10 of that separate record.

## What changes an individual PCM sample

The RAM2 buffer worker at `0x002c438c` first shifts the signed sample **arithmetically right by two** on both the word and halfword paths. It then passes stream 0, direction 0, the buffer pointer and its byte count at `0x002c43bc..0x002c43ca`. Through `0x002c4600 → 0x0c1a4110 → 0x0c1a407c` it reads the same stream-state layout as the setter. It can therefore use the callback's target when stream 0 is the first matching role and its ordinary processing gates are met. The wrapper skips software gain if +0x18 is clear; when enabled and the layout byte +0x1b is zero it passes the same buffer as source and destination to the packed worker at `0x0c1a4100`.

Within that packed worker, the current gain comes from the handle record's +0x10. The word paths (`0x0c0e0df2..0x0c0e0e02`, `0x0c0e0e40..0x0c0e0e50`) and the halfword paths (`0x0c0e0ea6..0x0c0e0eb6`, `0x0c0e0ef6..0x0c0e0f06`) convert signed integers to binary32, multiply, convert back **toward zero**, and store the word or low halfword. This sample operation adds no ±½ bias and has no separate saturation instruction. The earlier arithmetic shift and later integer conversion therefore round differently.

For example, consider standalone input samples −7 and +7 and an already-current gain of 0.75. The signed shift produces −2 and +1. The scaled values −1.5 and +0.75 return to the buffer as −1 and 0. The calculation does not assume that a newly written target is reached in one callback, or that later spatial and equalizer stages preserve those values.

The separate DAC2 setup call at `0x0c09ef16 → 0x0c09c654` instead reaches the [fixed-point gain path](xip-playback-dc-compensation.md) with 14 fractional bits and a signed 20-bit clamp. The fact that both gain setters use the volume conversion and additional factors does not put those factors into the PCM buffer twice. The routes have different destinations.

## Literal evidence

These half-open file ranges add 24 data bytes, with no new code roots.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x016094,0x016098)` | RAM2 veneer Thumb target, the software buffer entry. |
| `[0x085dc8,0x085dcc)` | Address of the codec's software-gain callback pointer slot. |
| `[0x18bf38,0x18bf3c)` | Shared stream-state base read by the base-gain setter. |
| `[0x18c10c,0x18c110)` | Same stream-state base read by the buffer wrapper. |
| `[0x18c758,0x18c75c)` | Playback role-array base used in the callback scan. |
| `[0x18ca90,0x18ca94)` | Installed callback's odd Thumb pointer. |

**Reproduce:** `python3 -B analysis/verify_xip_playback_software_gain_route.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_software_gain_route.py) pins the stock image and witnesses the local route and nominal sample arithmetic without running firmware or accessing hardware.

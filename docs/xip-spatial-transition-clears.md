# Spatial playback: request counts and exact transition clears

English | [Русский](xip-spatial-transition-clears.ru.md) · [Request and blend arithmetic](xip-spatial-transition-control.md) · [Delay rings](xip-spatial-delay-rings.md) · [Prefilter history](xip-spatial-delay-prefilter.md)

The local spatial PCM worker in **1.1.0.90** has distinct pending-on, pending-off and fade state. Reaching the tenth pending-on visit clears particular arrays; it does not run a general reset of all delay and FIR state. The visits are worker invocations, not a millisecond timer.

See also: [Spatial FIR: allocation and lifetime of the buffers](xip-spatial-fir-workspace-lifetime.md).

## Request versus activation

In Main RAM2, the checked request call `0x002c43ea` reaches veneer `0x002c45a0`, whose word load at `0x002c45a2` supplies the odd XIP entry `0x0c0df639`. It restores the original first argument before transferring control at `0x002c45a8`. The request routine at `0x0c0df638` exits unchanged if the requested word equals the active word C+0xa0. For example, an off request when active is still zero does **not** by itself clear an already armed pending-on flag.

When a differing request is 1, the setter at `0x0c0df666..0x0c0df682` sets the shared latch at `0x200de278` to 1 only if it was zero. In the local object C it clears both visit counts, arms pending-on C+0x98, clears pending-off C+0x9c and sets target C+0xe4 to binary32 1. A differing off request at `0x0c0df64a..0x0c0df658` instead clears pending-on, arms pending-off, clears both counts and sets target zero without writing active there.

## Which buffers the tenth on visit clears

The worker on the pending-on branch at `0x0c0dfa46..0x0c0dfa72` increments the current count before the comparison with 9. From zero, visits 1–9 skip the following clears. On visit 10 it writes active 1 and target 1 and clears the pending-on flag and its count. The clear sequence at `0x0c0dfa76..0x0c0dfaee` touches the following pointed-to buffers; M is the already configured working sample count at C+0x64.

| Pointer slot | Bytes cleared per buffer | Reached |
|---|---:|---|
| C+0xac and C+0xa8 | 512 bytes each | Always |
| C+0xb8 and C+0xc0 | 6 words each | Always |
| C+0x80 | 4M bytes | Always |
| C+0xbc and C+0xc4 | 6 words each | C+0x70 nonzero |
| C+0x84 | 4M bytes | C+0x70 nonzero |

For synthetic M=128, the sequence clears **1,584** bytes of buffers in the one-group case and **2,144** when the additional branch is taken. Both totals exclude scalar flag writes. The six-word clears include the four words consumed by the [prefilter](xip-spatial-delay-prefilter.md). This sequence does not pass the delay-ring base/cursor slots or FIR state workspaces to the zero-fill helper. It does not show that those other arrays stay unchanged through later PCM work.

## Off visits and the shared latch

The distinct pending-off branch at `0x0c0dfa18..0x0c0dfa40` increments its own count before the same test. The tenth visit clears pending-off and its count, and clears the shared latch **only if its old word is exactly 1**. It does not clear active in this branch. The separate [output ramp](xip-spatial-transition-control.md#control-and-blend-arithmetic) can clear active on the strict weight-below-step test; a pending-off visit count is not that test. The narrow latch setter at `0x0c0df614..0x0c0df630`, used from teardown at `0x0c1a3b72`, likewise makes the 1→0 write only for an old value of 1 on its off branch. No interpretation of the calls beyond these local state changes is required.

## Checked file spans

| Half-open span | Direct load | Value |
|---|---|---|
| `[0x016034,0x016038)` | `0x002c45a2` | `0x0c0df639`, request veneer target |
| `[0x0c7634,0x0c7638)` | `0x0c0df614` | `0x200de278`, shared latch pointer |
| `[0x0c768c,0x0c7690)` | `0x0c0df666` | Same pointer, enable request |
| `[0x0c7b84,0x0c7b88)` | `0x0c0dfa2a` | Same pointer, off expiry |

These add **16 bytes**. The verified veneer target adds exactly **82 instruction-candidate bytes** in `[0x0c7638,0x0c768a)`; it does not seed the literal pool. Verify without running firmware:

```sh
python3 analysis/verify_xip_spatial_transition_clears.py unpacked.bin
```

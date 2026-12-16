# Sensor segment 0: capture roots and trigonometric helpers

[Русский](sensor0-code.ru.md)

Static analysis of unpacked 1.1.0.90. Segment 0 maps file
`[0x1c8ea0, 0x1e0c80)` to the Thumb execution view starting at
`0x00540000`. File spans are half-open. Two roots and three bounded
dispatch tables extend the instruction walk; they do not prove which
paths run on an earbud. The data spans below are not code.

See also: [Sensor runtime callbacks](sensor0-runtime.md).

## Two roots from capture-service startup

Sensor startup calls `0x00546d04` at `0x0054009a`. The latter path
calls into the MCPP service at `0x00546d4c` → `0x005572e8`.
That service installs two independent entry points:

| New walk root | Static reference | What it is |
|---|---|---|
| `0x00548954` | `0x005572f0` loads odd pointer `0x00548955`, then `0x005572f2` calls `0x0054797c`; that setter stores the pointer at `0x2030bf3c` | Diagnostic name `mcpp_srv_received_cmd_handler`; dispatcher invokes the slot at `0x0054765c` |
| `0x00556d50` | `0x00557306`–`0x00557308` passes descriptor `0x2030468c` to `0x0054fe48`, whose `0x0054fe4c` extracts odd pointer `0x00556d51` | `mcpp_srv` thread entry; the descriptor also holds stack address `0x2030c618` and size 2,048 bytes |

The thread descriptor is 40 bytes at `[0x1e51ec, 0x1e5214)` in
segment 2, immediately after the MCPP diagnostic names and immediately
before the route record. Its name pointer is `0x20304054`. This is a
static thread descriptor, not a live stack measurement or a USB/Bluetooth
path.

## Bounded Thumb dispatch tables

All three selectors use a subtraction followed by an unsigned upper-bound
check. The branch target is **instruction address + 4 + 2 × entry**;
only the recorded entries seed the instruction walk.

| Instruction | Bound | File bytes and entry size | Example of the resolved behavior |
|---|---|---|---|
| `0x0054897e` (`TBB`) | input − 1 ≤ 11 | `[0x1d1822, 0x1d182e)`, 12 × u8 | First target `0x005489cc`; call `0x005489d6` → `0x00547c70` reaches the capture-open path, which selects the [capture algorithm table](sensor-callbacks.md#capture-dispatch) |
| `0x0054a1e8` (`TBB`) | input − 2 ≤ 8 | `[0x1d308c, 0x1d3095)`, 9 × u8 | Existing FIR-LMS configuration dispatcher; several selectors share a branch, so this is not nine distinct handlers |
| `0x0054b3d2` (`TBH`) | input − 2 ≤ 8 | `[0x1d4276, 0x1d4288)`, 9 × u16 | Coefficient builder `0x0054b3bc`, called from `0x004c6a08` and `0x0054acba`; first target `0x0054b3e8`, last `0x0054b8a4` |

For the third row the base is `0x0054b3d6`, not a rounded-down word boundary. Its first halfword is 9; the jump by 18 bytes lands directly after the table. The initializer loads the preset type at `0x0054ac3c`. For preset types 2 and 3 with a finite frequency strictly below half the sample rate, the branch at `0x0054ac74` preserves that type and goes directly to the call at `0x0054acba`. A separate branch executes `movs r3, #0` at `0x0054acb8` before the same call and selects the default at `0x0054b460`. See [the biquad setup trace](sensor-biquad-design.md).

With only the two new roots and three typed jump tables, the audit
walker on commit `3941140` added **11,008 candidate instruction bytes**
without removing any: segment 0 rose from 59,426 to 70,260, and segment
4 from 68,372 to 68,546. These are byte-set differences for this walk,
not verified totals of every function in the firmware.

## From filter coefficients to sine/cosine

The coefficient branch at `0x0054b3e8` uses the binary32
approximation to 2π at `0x0054b5dc` to form
`θ = 2π × r2 / r1`, for a nonzero denominator.
The veneer `0x0054f5a4` goes to `0x00552878`, whose small-angle
route uses the sine-like kernel `0x005547ec`. The veneer
`0x0054f5a8` goes to `0x005527f0`, whose small-angle route uses the
cosine-like kernel `0x0055406c`. Both larger-angle routes call
`0x005531ac`, mask the returned quadrant to two bits, and select a
kernel/sign. This identifies the arithmetic, not the source library
identity or an implementation accuracy bound.

For selector 2, the five stored terms match a low-pass biquad form:
with `α = sin(θ)/(2Q)` and `D = 1+α`, offsets
+8/+0xc/+0x10 hold `(1−cosθ)/(2D), (1−cosθ)/D, (1−cosθ)/(2D)`;
+0/+4 hold `−2cosθ/D, (1−α)/D`. Selector 3 substitutes
`(1+cosθ)/(2D), −(1+cosθ)/D, (1+cosθ)/(2D)` for the feed-forward
terms, matching a high-pass form. The calls use
`0x0054b408` / `0x0054b418` for selector 2 and
`0x0054b494` / `0x0054b4a4` for selector 3. No particular app EQ
band or physical microphone channel follows from these two cases.

| File span | Entries | Evidence |
|---|---:|---|
| `[0x1d447c, 0x1d4480)` | 1 × u32 | 2π literal read at `0x0054b3ec` |
| `[0x1d4874, 0x1d4894)` | 8 × u32 | Second 2π copy plus seven filter-design constants, all read by the case at `0x0054b6ac` |
| `[0x1dc280, 0x1dc2b8)` | 14 × u32 | Mixed binary32 constants and pointers in the argument reducer, beginning at `0x005533e0` |
| `[0x1dcff0, 0x1dd010)` | 8 × u32 | Cosine-like polynomial coefficients and two comparison literals, read from `0x0055408a` onward |
| `[0x1dd2ac, 0x1dd2bc)` | 4 × u32 | Reduction pointer, 0, 256, and 1/256; referenced at `0x00554184`, `0x005541be`, `0x0055423c`, `0x00554234` |
| `[0x1dd680, 0x1dd68c)` | 3 × u32 | Leading π/2 term 1.5703125, tail pointer and zero; anchor `0x00554580` reads the leading term |
| `[0x1dd700, 0x1dd71c)` | 7 × u32 | Sine-like polynomial constants, including binary32 approximations to ±1/6, read from `0x00554808` onward |

Three additional side tables sit in segment 2 rather than in that code.
At `0x005532fc`, the medium-angle reducer compares masked absolute
input bits against a table indexed by rounded multiple minus one. Its
32 stored words (`[0x1e7054, 0x1e70d4)`, VA `0x203064f4`) match
binary32 multiples 1…32 of π/2 with the low 8 bits cleared. The checked
branch jumps around the table above index argument 31, so storage length
is not a count of used entries. The large-angle path at
`0x00553262`–`0x0055326e` passes `0x20306574` as a table
pointer, and `0x005541d0` indexes it in 4-byte steps. Its first
198 words (`[0x1e70d4, 0x1e73ec)`) match the exact first 198
base-256 digits of 2/π, one digit per u32. The following zero word
is excluded from the annotation. Finally, the reduction accumulation at
`0x0055458e`–`0x005545aa` reads binary32 terms from
`0x203068e4` (`[0x1e7444, 0x1e746c)`, 10 words); their sum with the leading local term
approximates π/2. These extents describe stored data, not a claim that
every entry is accessed for all inputs.

```sh
python3 analysis/verify_sensor0_code.py unpacked.bin
```

The checker reads bytes and disassembles anchor instructions. It does not
execute or alter firmware.

# Main RAM2: audio, window selection and timebase utilities

English | [Русский](ram2-utilities.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Verified entries and data within unpacked file range `0x012dee..0x015790` of firmware **1.1.0.90**. Main RAM2 starts at file `0x00b5a8`. Its instruction alias starts at `0x002b9b20`; the static walker uses the load view starting at `0x200b9b20`. Add `0x1fe00000` to an instruction-side address to obtain the corresponding load-view address. File intervals are half-open. No target code was executed.

See also: [RAM2 tail utility routines](ram2-tail.md).

See also: [Audio ring position from a RAM2 snapshot](ram2-audio-ring-position.md).

## Half-window descriptor selector

The call at `0x0c0e45da` goes through XIP veneer `0x0c1b6450` to `0x002c2d50`. Its error diagnostics reference the name `get_conj_win_half`. The following results were recovered from explicit size compares and return blocks. Each successful branch writes a flag through the third argument and returns a RAM pointer in the first register.

| Window size | Frame size → returned pointer / flag |
|---:|---|
| 128 | 60 → `0x200c513c` / 0; 64 → `0x200c4aa8` / 0 |
| 256 | 60 → `0x200c49a4` / 1; 64 → `0x200c4e34` / 1; 120 → `0x200c49a4` / 0; 128 → `0x200c4e34` / 0; 160 → `0x200c4b2c` / 0 |
| 512 | 120 → `0x200c4c30` / 1; 128 → `0x200c4f38` / 1; 240 → `0x200c4c30` / 0; 256 → `0x200c4f38` / 0 |

Eleven accepted pairs use seven distinct pointers; a reused pointer does not imply the same flag. Back in the caller, `0x0c0e45e6` shifts 1 by the returned flag before a square root and floating-point division used while processing window coefficients. The flag is not an extra frame-size setting. The pointed-to arrays are outside the scoped window; the new annotation covers the consumed pointer and diagnostic pool, not the coefficient contents.

## Sample-rate processing callbacks

The two constructors at `0x0c1b452c` and `0x0c1b46a0` allocate 28-byte wrapper objects. The branch tables at `0x0c1b455a` and `0x0c1b46ce` each have eight guarded entries. Calls from the [voice PCM initialization path](call-audio.md) reach the constructors. In both factories, the lower four indices select odd pointer `0x002c3001`; the upper four select `0x002c2e49`. A `STRD` stores processing state and the selected pointer at wrapper offsets `+0x14` and `+0x18`, respectively. Both factories have branches for each of the factors **2, 3, 4 and 6**; the factor alone does not distinguish the two callbacks.

The veneer `0x0c1b58d0` reaches wrapper `0x002c32b8`, which loads the same state and pointer pair at `0x002c32c8` and calls the pointer at `0x002c32cc`. It also passes the wrapper's three words at `+0x08`, `+0x0c` and `+0x10` as additional arguments. The two targets dispatch on width selectors **16, 24 and 32**. Target `0x002c2e48` calls the width-specific kernels before buffer rearrangement; target `0x002c3000` rearranges the buffer before tail-calling the same kernels via RAM2 veneers `0x002c47d0`, `0x002c4640` or `0x002c48b0`. The 24 and 32 cases use four-byte lanes; do not infer a 32-bit integer interpretation for both. In particular, the 32-selector kernel uses floating-point loads and multiplies.

This traces the two workers' different staging order without treating the wrapper as the whole resampling algorithm. Constructor rates, factors and widths are local parameters, not evidence of negotiated Bluetooth rates or bit-perfect audio.

## Audio progress and timebase

| Ordinary call → XIP veneer → RAM2 instruction alias | Verified role |
|---|---|
| `0x0c1a439a` → `0x0c1b5430` → `0x002c367c` | Audio progress snapshot. It accepts channel indices up to 31, splits the index into bank and low nibble, and uses a 32-byte channel stride. Under a saved/restored priority mask it samples two words twice, at channel-relative offsets `+0x10c` and `+0x100`. The low 12 bits of the first word determine whether to keep the first pair or return the second. Its caller uses the returned pair in an audio buffer-position calculation. |
| `0x0c0986de` → `0x0c1b6030` → `0x002c36ec` | Timebase measurement. A nonnull output pointer allows a DWT cycle count to be cleared, started and read back; the routine also references a peripheral counter at `0x40003004`. |
| `0x0c09a986` → `0x0c1b60b0` → `0x002c37b4` | Short polling delay while a board routine sequences GPIO. The wait loop compares a counter difference with an integer threshold derived via multiply-high and shifts. It is not an RTOS timer and does not measure wall-clock time in this analysis. |

## Half-open data boundaries

| Unpacked range | Annotation ID | Data |
|---|---|---|
| `0x01489c..0x0148d0` | `ram2-half-window-selector-literals` | Thirteen consumed pointer literals |
| `0x015168..0x015174` | `ram2-audio-counter-address-literals` | Three audio counter and diagnostic address literals |
| `0x015234..0x01523c` | `ram2-timebase-measurement-literals` | DWT base and peripheral counter base |
| `0x0152ac..0x0152b8` | `ram2-timebase-wait-literals` | Peripheral counter base and two reciprocal multipliers |

The first two spans immediately follow calls to a non-returning diagnostic entry `0x002b4a48`, through `0x002b4a96` to `0x002b547c`. The checker follows the latter's bounded local control flow, assumes nested calls may return, and finds no local return, only a terminal self-loop at `0x002b55c8`. A naive call-fallthrough walk therefore misclassifies both pools; this proof supports skipping continuation at the verified sites, not globally treating arbitrary diagnostics as terminating.

The four disjoint spans total **84 bytes**. The seven verified entries provide candidate-walk seeds; they do not justify classifying the rest of the window as code or identifying every routine reached from them.

```sh
python3 analysis/verify_ram2_utilities.py unpacked.bin
```

# Main RAM2: trigonometric reduction tables used by audio math

English | [Русский](ram2-final-audio.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Static evidence for stock firmware **1.1.0.90**. The principal search range is unpacked file `0x0179fc..0x019b88`; two ordinary veneer literals are documented immediately earlier in the RAM2 tail. File intervals are half-open. Main RAM2 file `0x00b5a8` maps to the instruction view at `0x002b9b20` and the load view at `0x200b9b20`. No firmware was executed.

## Audio caller

The PCM worker calls the dynamic-EQ worker at `0x002c4454` through veneer `0x002c4850`. The latter loads the odd XIP pointer `0x0c0de815` from file `0x0162e4` and branches to it. In the EQ worker, call `0x0c0de95c` passes the filter inputs to the coefficient builder at `0x0c0e13c4`; the type-8 table row selects `0x0c0e17f0`. This branch forms the normalized angle **2πf/Fs** and passes it to binary32 sine at `0x0c0e1808` and cosine at `0x0c0e188a`. Both wrappers can call the same argument reducer, `0x0c1b303c`, to determine the quadrant and a smaller argument for the polynomial kernels. See also [Dynamic EQ](xip-audio-tail.md).

The binary64 reducer is the separately documented RAM2 routine `0x002c0a88` reached at `0x0c1b2eae`; its large-argument call at `0x002c0b96` enters veneer `0x002c4800`. File `0x016294` gives the odd pointer `0x0c1b32a9` to its XIP reduction kernel. This is a separate precision path, not a second stage of the binary32 EQ operation.

## Four complete numerical arrays

| File span | Representation | Verified consumer |
|---|---|---|
| `0x017f1c..0x017f9c` | 32 u32: upper words of binary64 values for kπ/2, k=1..32 | Load and indexed read at `0x002c0c9a..0x002c0c9e` |
| `0x017f9c..0x0180a4` | 66 u32: sequential 24-bit digits of 2/π | Argument literal at `0x002c0b88`; kernel indexed read at `0x0c1b3310` |
| `0x0180bc..0x01813c` | 32 u32: binary32 kπ/2 words with low 8 bits cleared, k=1..32 | Load and indexed read at `0x0c1b3184..0x0c1b318c` |
| `0x01813c..0x018454` | 198 u32: sequential 8-bit digits of 2/π | Argument literal at `0x0c1b30f2`; kernel indexed read at `0x0c1b3c54` |

The medium-angle reducers index the multiple arrays at **n−1** and skip the read when **n > 31** on the checked paths; the stored 32nd entry is not evidence that these branches use it. The digit arrays contain exactly the same 1,584 bits of the fractional expansion of 2/π in different groupings. The checker recomputes π and matches every stored digit and every entry of both multiple arrays. This establishes the stored data and code references, not how many terms are used for a particular input.

## Reconstruction terms and precision tables

| File span | Data and witness |
|---|---|
| `0x018460..0x018498` | Seven trailing binary64 split terms for π/2: base loaded at `0x0c1b3750`, then doubles read at `0x0c1b3768`. A separate inline literal supplies the leading term. |
| `0x018498..0x0184a8` | Binary64 kernel's initial convolution parameters **[2, 3, 4, 6]**, indexed at `0x0c1b32c0`. |
| `0x0184ac..0x0184d4` | Ten trailing binary32 split terms for π/2: base loaded at `0x0c1b4012`, then floats read at `0x0c1b4022`. A separate inline literal supplies the leading term. |
| `0x0184d4..0x0184e0` | Binary32 kernel's initial convolution parameters **[4, 7, 9]**, indexed at `0x0c1b3c10`. |

Both checked reduction calls put index **2** on the stack, which selects initial convolution parameters **4** and **9**, respectively. These parameters seed the digit work; they are not array sizes, inclusive read counts, or fixed iteration counts. Adding each full set of split values to its leading inline literal reproduces π/2 to within **10⁻⁵⁷** (binary64 terms) or **10⁻²⁶** (binary32 terms), using high-precision addition of the stored values rather than emulating firmware execution. The adjacent RAM2 copies of the leading terms are excluded: the shown loops read their leading values from XIP literals instead.

## Boundary checks

A second window initializer calls the existing half-window selector at `0x0c1b4b4e` and reads signed halfwords at `0x0c1b4b78`. It accepts frames of **60, 64, 120 or 128** samples before that call. Like the initializer in [RAM2 tail](ram2-tail.md), it does not supply frame **160**. The [matching sensor array](ram2-mirrored-half-window-bank.md) establishes the extent of the seventh table at file `0x0165b4`, not its use by this initializer.

The verifier records **10 disjoint data spans / 1,444 bytes** and one veneer-proven XIP entry. It does not interpret the remaining zero-filled tail or unrelated bytes. The calls show that the code is linked and identify the ordinary EQ path, but do not show that realistic EQ angles enter the large-argument reducer, that a preset is active, or how the earbuds behave in a listening session.

```sh
python3 analysis/verify_ram2_final_audio.py unpacked.bin
```

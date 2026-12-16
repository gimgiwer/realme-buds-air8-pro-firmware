# Main MCU equalizer: parameter and coefficient records

English | [Русский](eq-coefficients.ru.md) · [Firmware analysis](firmware-analysis.md)

The **1.1.0.90** image contains a hardware coefficient preparation path with evidence for up to 40 parameter records per configuration. It is not a statement that the consumer app exposes 40 bands. All code addresses below use the `0x0c…` Thumb execution view. File offsets refer to the unpacked image.

See also: [EQ coefficient installation](eq-installation.md).

See also: [Playback EQ reference and header offset](xip-playback-eq-reference-preset.md).

See also: [Equalizer sine and cosine kernels](xip-f32-eq-trig-kernels.md).

## How records get combined

- At `0x0c1a39c0` a dispatch helper calls `0x0c1a38c0`, which copies **`0x28c` bytes** (652) from the supplied configuration. This is exactly `12 + 40 × 16`; the copy length does not imply all 40 positions are occupied. The first 12 bytes are two floats and a signed count, read at offsets 0, 4 and 8. The 16-byte entries begin at `+0x0c`.
- The helpers at `0x0c07b054` and `0x0c07b084` independently check their tuning-data markers, then return one **`0x4c`-byte** block, or clear the destination and return zero if unavailable. The merge path at `0x0c1a394a` sums the two float header values and copies exactly four 16-byte entries to `cfg + 0x0c + 16 × count`, then increments the count by four. This is a local tuning-record merge; the code alone does not establish which consumer choice or saved preset caused it.
- `0x0c1a3884` is a helper called after the merge (or on its no-addition path). The literal used in the two float additions is **0.0** at unpacked `0x18b8b4`; for ordinary finite gain values it is not a gain boost. At `0x0c1a389e` it compares the updated count with 40 and takes a diagnostic path above 40. An independent count check is present at compiler entry `0x0c0ad938` (comparison `0x0c0ad958`).
- At `0x0c1a390c` and `0x0c1a3920` the merge routine invokes the compiler twice with separate parameter blocks; copies of **`0x3c4` bytes** each go to `0x20135974` and `0x20135d38`. These buffers are exactly adjacent, not two copies of the input parameters.

## From parameters to fixed-size coefficient blocks

| Location | Value in the checked path |
| --- | --- |
| Input + `0x00/0x04` | Two floats. At `0x0c0ad95e..0x0c0ad99e`, the compiler selects offset 0.0 when the local getter `0x0c07e844` returns zero and 5.0 otherwise. It evaluates `10^((h + offset)/20)` for each header float `h`. This is separate from the zero additions in the merge helper. |
| Input + `0x08` | Count, read as a word. The normal iteration steps through 16-byte entries. |
| Entry + `0x00` | Type byte used by the coefficient selector `0x0c0ad830`. |
| Entry + `0x04/0x08/0x0c` | Float operands; the middle value is compared against half the rate and divided by the rate on the design path. That supports interpreting it as a center/cutoff frequency. |
| Coefficients @ `0x200d9064` | Two adjacent `0x3c4`-byte blocks (`0x788` bytes cleared together). A 4-byte header is followed by 40 slots of 24 bytes each; the compiler increments the coefficient pointer by 24 per entry. |

The coefficient loop compares frequency to half the rate at `0x0c0ada58..0x0c0ada64`. Frequencies below the bound go to filter design. Otherwise it prepares identity coefficients before any first-band gain handling. The stored identity word is `0x08000000`, and the numeric conversion uses the double scale (2^{27}) (literal `0x41a00000:0x00000000`), consistent with 27 fractional bits.

Do not infer filter names from the seven `ELE_IIR_EQ_*` strings alone. The hardware coefficient selector at `0x0c0ad830` directly dispatches type values **0–5** below the frequency bound; another value routes to a diagnostic at `0x0c0ad920`. Type 5 writes coefficient pairs in reverse order between the two sections. The separately observed name function at `0x0c105dd4` indexes a **seven-entry** table (0–6). That proves the diagnostic names exist, not that type 6 works through the hardware compiler or that both numbering schemes are identical.

## Reproduce

```sh
python3 analysis/verify_eq_coefficients.py unpacked.bin
```

The check uses Capstone to verify the two copies, their literals and 16-/24-byte stride, the count checks, and the two separate type paths. No stream, preset or device was modified.

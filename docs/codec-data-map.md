# CP slot 6: LLAC lookup tables and strings

English | [Русский](codec-data-map.ru.md) · [CP audio](cp-audio.md) · [Byte evidence](byte-evidence.md)

These annotations describe stored **decoder data** in **1.1.0.90**. Slot 6 has code at unpacked file offsets `0x02d13c..0x039884` and initialized data at `0x050f24..0x05a4c8`. Code addresses below use the slot's `0x00200b80` execution alias; data addresses use RAM base `0x20010300`. **All file spans are half-open.** The checker verifies 16 disjoint spans totaling 26,371 bytes, not the entire slot.

See also: [LLAC synthesis window data](cp6-coefficients.md).

## Nominal decoder tables

The registered CP worker calls `0x00209a70` at `0x00208ce6`. The branch identified by the LLAC initialization and decode strings reaches `0x00208aa4` at `0x00209db0`. From there the calls at `0x00208bcc` and `0x00201048` reach `0x00200b84`. It calls the indexed lookup routine at `0x00200ebe` and the signal-scaling routine at `0x00200f9c`.

| Unpacked span | Bytes | Confirmed use and extent |
| --- | ---: | --- |
| `0x051198..0x052298` | 4,352 | Table base `0x20010574`; `0x00201c54..0x00201c5c` computes a row offset of 68 × index and `0x00201cae` loads from it. The next referenced object is an MDCT diagnostic string. The stored extent fits 64 rows. |
| `0x052810..0x056810` | 16,384 | Four 1,024-word slices from `0x20011bec`. Loads at `0x00201c42`, `0x00201d44`, `0x002020d4` and `0x0020235c` use word index additions of 0, 1,024, 2,048 and 3,072. The next table starts exactly one more slice later. |
| `0x056810..0x057a10` | 4,608 | Parallel table at `0x20015bec`. Instructions `0x00201c4a..0x00201c52` compute 72 × index and read a word for a comparison; the other table supplies a word for a multiplication. The stored extent up to the distinct base referenced at `0x00206e9c` fits 64 rows. |

The row counts describe storage between the identified boundaries. The byte map does not prove that every element is reachable or independently identify all word meanings.

## Scaling without a general power function on this path

| Unpacked span | Words | Binary32 values |
| --- | ---: | --- |
| `0x05237c..0x052510` | 101 | Rounded values of 2^(j/100), j = 0–100 |
| `0x052510..0x052578` | 26 | Exact values of 2^j, j = 0–25 |

The LLAC signal routine identified by `alg_signal_bb` copies exactly 404 and 104 bytes into local scratch at `0x0020804c..0x0020805e`. At `0x002080a0..0x002080fa` it takes an integer exponent entry, scales the fractional part by 100 and blends two adjacent fractional entries before multiplying. The negative path at `0x00208102..0x00208162` evaluates the positive magnitude and takes a reciprocal. This identifies a base-two scaling approximation used in the ordinary decoder. It is not a measurement of acoustic gain or lossless output.

## Rate-indexed initialization data

| Unpacked span | Confirmed use |
| --- | --- |
| `0x059724..0x05973c` | Six 32-bit entries indexed by the rate class at `0x002084ac`; result is stored at context +0x40. The 44.1 kHz branch overrides the result with 440 at `0x002084c2`. |
| `0x05981c..0x0598ac` | Six consecutive 24-byte arrays, starting at `0x05981c / 0x059834 / 0x05984c / 0x059864 / 0x05987c / 0x059894`. The first pair is indexed for context +0x0c, and the next pair supplies context +0x58/+0x5c. The final pair supplies alternative addresses for context +0x10. The code at `0x00208590..0x00208612` derives a rate class and explicitly selects 4 or 5 in two branches. |

In the first pair of arrays only one word is nonzero, a pointer to `0x20018b18` in the same data slot. Classification of these arrays does not show negotiated rate support, physical channel assignment or a publicly exposed setting.

## Code-referenced strings

Null terminators are counted; intervening bytes are not classified as strings.

| Unpacked span | Kind or name | Referencing instruction |
| --- | --- | --- |
| `0x0522a8..0x0522f6` | LLAC MDCT source path | `0x002064be` |
| `0x0522f8..0x052305` | `alg_mdct_a36` | `0x002064bc` |
| `0x05232c..0x05237c` | LLAC signal source path | `0x00208176` |
| `0x052578..0x052586` | `alg_signal_bb` | `0x00208174` |
| `0x0598bc..0x059906` | LLAC initializer source path | `0x00208234` |
| `0x059990..0x0599a3` | `llac_dec_mem_alloc` | `0x002087ba` |
| `0x059a10..0x059a27` | `a2dp_cp_lhdc_cp_decode` | `0x00208d88` |
| `0x059bc4..0x059bd9` | `a2dp_audio_lhdc_init` | `0x002096f6` |
| `0x059c74..0x059c91` | `BES-LLAC-4.0.7_220722_124943` | `0x002097e8` |

The last string is returned by a helper called at `0x0020955e`. It labels the library build, not the version negotiated on a device.

## Reproduce

Run `python3 -B analysis/verify_codec_data_map.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_codec_data_map.py) reads the overlay directory, verifies static consumers and hashes the lookup ranges. It independently checks all 127 exponent entries against their numeric formulas.

# ANC assist: which configuration words have a known use?

English | [Русский](assist-config-coverage.ru.md) · [Outer ranges](init-peripherals.md) · [Module registration](assist-registration.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90**, the stored `AncAssistConfig` spans **1,516 bytes** at unpacked `[0x241c50,0x24223c)`. The block starts at `0x200cbccc` in the main initialized-data view. Its size, `0x5ec`, comes from the compiled getter and [copy path](xip-anc-assist-update-copy.md). A copy proves a length, not the meaning of the copied words.

Of those bytes, **316** have an identified field-level use and **1,200** remain opaque. The 316 bytes represent 79 four-byte words, not 79 user settings. Values in the image are initial values. Setup callbacks may change them before the worker takes its own copy.

| Report | What the code does with the words | Bytes |
| --- | --- | ---: |
| [Shared fields](xip-anc-assist-config-prefix.md) | Tests setup flags, derives gates and selects parts of the update path. | 72 |
| [Noise score](xip-noise-assist-score.md) | Maps frequency bounds to bins, checks the peak and counts accepted polls before combining two band measurements. | 72 |
| [Pilot settings](xip-anc-assist-pilot-config.md) | Delays the reference, sets the reduction interval and selects thresholds for a conditional trend check. | 104 |
| [Wind and leakage](xip-anc-assist-leak-wd-config.md) | Chooses the local branch, count and threshold pairs, and passes the custom branch's arguments. | 68 |

## Opaque intervals

All intervals are half-open. Relative offsets use the start of this one block. The following ten gaps and the sixteen field spans in the four reports partition the block without overlap. For example, the KWS and FIR leakage setup methods write +`0x40` and +`0x5c`. Without a separate use that explains the resulting values, those words stay in the gaps. The same applies to the final 736 bytes: the full copy includes them, but the absence of an identified field reader here is not proof of dead data or padding.

| Relative bytes | Unpacked file bytes | Length |
| --- | --- | ---: |
| `[0x000,0x014)` | `[0x241c50,0x241c64)` | 20 |
| `[0x040,0x04c)` | `[0x241c90,0x241c9c)` | 12 |
| `[0x050,0x054)` | `[0x241ca0,0x241ca4)` | 4 |
| `[0x05c,0x060)` | `[0x241cac,0x241cb0)` | 4 |
| `[0x064,0x068)` | `[0x241cb4,0x241cb8)` | 4 |
| `[0x074,0x0e8)` | `[0x241cc4,0x241d38)` | 116 |
| `[0x118,0x17c)` | `[0x241d68,0x241dcc)` | 100 |
| `[0x194,0x254)` | `[0x241de4,0x241ea4)` | 192 |
| `[0x2ec,0x2f8)` | `[0x241f3c,0x241f48)` | 12 |
| `[0x30c,0x5ec)` | `[0x241f5c,0x24223c)` | 736 |

The [coverage checker](../analysis/verify_assist_config_coverage.py) compares the image and block hashes with the expected digests and tests the source and class of **every byte** against the disjoint field ranges. It does not duplicate the four arithmetic checks. The [original initializer study](init-peripherals.md) also bounds a separate 5,076-byte configuration block. Together the two blocks contain 6,592 bytes: 316 assigned here and 6,276 still opaque. This is a reclassification, not 316 newly located bytes.

```sh
python3 analysis/verify_assist_config_coverage.py unpacked.bin --intervals
```

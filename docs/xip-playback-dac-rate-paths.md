# Main playback DAC and DAC2 rate setup

English | [Русский](xip-playback-dac-rate-paths.ru.md) · [Rate records](xip-layout.md) · [Codec setup diagnostics](xip-codec-hal-labels.md) · [Local playback open and start](stream-lifecycle.md#local-output-open-start-stop-close)

In **1.1.0.90** the main playback DAC and DAC2 use the same local sample-rate table. The checked music open and setup path selects the main DAC branch, not DAC2. The table lists requested rate keys and three associated clock values; it is not an 18-frequency PLL table or a list of supported Bluetooth sample rates.

## Entry versus lookup site

The entry of `hal_codec_dac2_setup_stream` is `0x0c09ecd8` in the instruction view, corresponding to `0x2c09ecd8` in the flash view. The direct setup call at `0x0c0a589e` reaches that entry and the setup's diagnostics reference the name. The instruction at `0x0c09ed54` (flash view `0x2c09ed54`) is **the load of the rate-table pointer**, 0x7c bytes into the function. The separately traced close-path call at `0x0c0a5a28` uses only the volume-work bit; it does not prove a rate setup on close.

The main entry is `0x0c09e208`. Its direction argument 0 takes the playback lookup at `0x0c09e252`; capture has a separate rate table and is not included here. Both playback paths examine bit 1 of configuration word +0x14 before scanning. The requested rate is read as a full word at config +4. The first comparison uses immediate 8,463, equal to row zero's key; the remaining iterations load the next 16-byte row. Both require **exact equality**, not nearest-rate selection.

## Shared table, separate setup selection

The pointer `0x2c1d96e0` maps to the unpacked file range `[0x1c16e0,0x1c1800)`. There are exactly 18 rows of 16 bytes, and the scan limits at `0x0c09e264` and `0x0c09ed64` are both 18. The first two words of each row are the rate key and row clock. The table is not sorted by rate: its three 24 MHz rows come first.

| Exact rate keys (Hz) | Row clock (Hz) |
| --- | ---: |
| 8,463; 16,927; 50,781 | 24,000,000 |
| 7,350; 14,700; 22,050; 44,100; 88,200; 176,400; 352,800 | 22,579,200 |
| 8,000; 16,000; 24,000; 32,000; 48,000; 96,000; 192,000; 384,000 | 24,576,000 |

Both lookups check that row byte +8 is divisible by row byte +9; the +10 and +11 selectors are read separately. The table's auxiliary bytes are not additional independently selectable rates. With the local fractional route disabled, the three 24 MHz rows reach the “playback sample rate … is for resample only” diagnostic in either setup. With the route enabled, the DAC2 worker takes a separate path for those rows; it does not use them in the ratio calculation below.

For the other clock families, the checked DAC2 fractional setup can query the saved reference via `0x0c09edde → 0x0c1b5b50`, and compute binary32 `row_clock / reference_clock` at `0x0c09edf2`. For ordinary ratios below 4 it multiplies by 2³⁰ and converts to an unsigned step by discarding the fractional part (`0x0c09ee02..0x0c09ee0e`). With the initialized 24 MHz reference as input to this calculation, the 44,100 Hz row gives step `0x3c361140` and the 48,000 Hz row gives `0x41893780`. These are host arithmetic examples, not measured sample rates or step updates during playback. This setup is separate from the [ongoing fractional-step tuning](xip-codec-fractional-step.md).

## Which branch the checked music path requests

The ordinary music setup stores **device tag 2** in its open configuration at `0x0c1a8918..0x0c1a891c` and invokes stream 0, direction 0, at `0x0c1a8968`. The open helper reads the tag at `0x0c1a4e82`; its setup dispatcher at `0x0c1a4b94..0x0c1a4ba0` separates tag 2 from tag 3. The tag is a local device selector, not a radio codec selector.

| Device tag | Ordinary local setup path |
| --- | --- |
| 2, checked music stream | `0x0c1a4ce0 → 0x0c0a512c`, then `0x0c0a5242 → 0x0c09e208` with playback direction 0. |
| 3, separate DAC2 branch | `0x0c1a4d1a → 0x0c0a57e8`, then `0x0c0a589e → 0x0c09ecd8`. |

The music path reads the requested rate from `0x200ce1b0` and stores it in the stream configuration at `0x0c1a890e..0x0c1a8910`. The initialized word at file `0x244134` is **48,000**. That is a startup value in a mutable cell, not a hard-coded rate for every call or listening session. The table and configuration do not show that the device played sound or which rate was active in a test.

## Literal evidence

The following half-open file ranges add 72 data bytes. The table itself is already documented. The code census replaces the former interior entry with the real DAC2 setup entry. Eight exact diagnostic calls reach the existing non-returning helper; those stops prevent the census from treating their adjoining literal pool as instructions, removing 70 false candidates without adding code bytes.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x086548,0x08654c)` | Shared rate-table pointer read by the main playback lookup. |
| `[0x086fec,0x086ff8)` | Shared table pointer, 24 MHz comparison value and Q30 scale used in DAC2 setup. |
| `[0x086ff8,0x087024)` | Eleven name/message pointers read by the second-DAC setup diagnostics. |
| `[0x087024,0x087028)` | Address of the second-DAC rate-index cache, read by that setup. |
| `[0x190b50,0x190b54)` | Address of the mutable music playback rate cell. |
| `[0x244134,0x244138)` | Initialized 48,000 Hz rate value, not a live reading. |

**Reproduce:** `python3 -B analysis/verify_xip_playback_dac_rate_paths.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_dac_rate_paths.py) pins the stock image, ordinary call paths, exact row keys and nominal arithmetic without running firmware or accessing hardware.

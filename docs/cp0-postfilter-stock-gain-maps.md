# CP0 post-filter: stock gain inputs and band geometry

English | [Русский](cp0-postfilter-stock-gain-maps.ru.md) · [Stock voice preset directory](ram1-voice-dsp.md) · [Setup scalar arithmetic](cp0-voice-setup-scalar-maps.md) · [Band gains and interpolation](cp0-band-gain-interpolation.md)

Stock **1.1.0.90** contains separately consumed setup gains, cap and numerator inputs, and band geometry inside the bounded CP0 noise-suppression preset. This identifies **76 bytes** used by the local post-filter only. In this record its local processing gate is zero. That does not disable the parent module, identify a live path or establish that a device used the original record unchanged.

## From the stock directory to the post-filter

The preset-directory row at `0x00a394` supplies RAM pointer `0x200b851c`, size 208 and module ID `0x042200`. The ordinary setter `0x002071c4` copies that record to parent +8. It then passes parent +`0x6c` to the post-filter setup at `0x00207220`, so the local source starts at stock record +`0x64`, file `0x00a430`. The setup at `0x002068bc` copies 108 bytes into its private parameter record P. The offset translation therefore comes from two independent source/destination paths, not from matching similar-looking float values.

| Main RAM1 file range | Fields in P | Stock values and local reader |
| --- | --- | --- |
| `[0x00a430,0x00a434)` | +0 | u32 **0**, tested at `0x0020696e..0x00206974`; zero skips the enabled post-filter processing branch. |
| `[0x00a434,0x00a444)` | +4 through +`0x10` | Four f32 setup gains **[0.95, 1, 1.5, 1.2]** (shown rounded). `0x00206918..0x00206922` passes P+4 to the setup interpolation, independently of the maps below. |
| `[0x00a44c,0x00a45c)` | +`0x1c` through +`0x28` | Four f32 cap operands, all **−45**, loaded in the setup loop at `0x002068e0`. |
| `[0x00a45c,0x00a46c)` | +`0x2c` through +`0x38` | Four f32 numerator operands, all **−120**, loaded at `0x00206900`. |
| `[0x00a46c,0x00a478)` | +`0x3c` through +`0x44` | Three f32 band centers **[500, 2200, 3200]**, read at `0x002065ec..0x002065f8`. |
| `[0x00a478,0x00a484)` | +`0x48` through +`0x50` | Three f32 band widths **[200, 500, 1000]**, read in the same interpolation helper. |

The cap and numerator arrays are fed to separate power-helper calls with base 10 after binary32 division by 20. Their **ideal** amplitudes are about **0.00562341** and **0.000001** respectively, not the four literal setup gains. The report does not claim bit-exact power results for these nontrivial exponents. The value 2200 is a **center coordinate**; it is not passed to either exponent calculation.

## Stock inputs on a finite host grid

Using the checked 257-bin shape and a host rate argument of 16,000, the interpolation grid is 31.25 per bin. The stored centers truncate to **[16, 70, 102]** and the stored widths give half-widths **[3, 8, 16]** after the separate multiply by 0.5. The three ramps then write **13–18**, **63–78** and **87–118**, inclusive, in the documented order. This calculation uses the direct setup gain vector and does not assume the post-filter's enabled frame path runs.

| Selected bin | Setup curve f32 word |
| ---: | --- |
| 0 | `0x3f733333` |
| 14 | `0x3f75c28f` |
| 70 | `0x3f9dddde` |
| 78 | `0x3fc00000` |
| 102 | `0x3fad6b5b` |
| 118 and 256 | `0x3f99999a` |

The per-bin calculation is an offline reference, not a measured frequency response or a claim about a microphone or sample-rate negotiation.

<a id="checked-file-spans"></a>

## Checked file spans

The six ranges in the field table promote 76 bytes out of the existing bounded preset. The remaining 132 bytes stay opaque. No new roots, model data or firmware execution. The [checker](../analysis/verify_cp0_postfilter_stock_gain_maps.py) pins the stock image, ordinary setter and consumer witnesses, exact fields and finite host curve.

```sh
python3 -B analysis/verify_cp0_postfilter_stock_gain_maps.py unpacked.bin
```

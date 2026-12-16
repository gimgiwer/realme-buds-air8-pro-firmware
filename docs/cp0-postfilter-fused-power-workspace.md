# CP0 Post-Filter: Reference Scratch Reused for Fused Power

English | [Русский](cp0-postfilter-fused-power-workspace.ru.md) · [Earlier reference magnitudes](cp0-postfilter-reference-band-input.md) · [Run gathers and smoothing](cp0-postfilter-run-smoothing.md)

Stock **1.1.0.90**. On the enabled slot-0 post-filter path, C+`0x1c` denotes a pointer to a bin workspace, **not** a permanent reference-power input. Its contents change from scaled magnitudes of the reference spectrum to scaled squared magnitudes of the fused spectrum. The later retention aggregate reads the overwritten data.

## Same destination, different operands and order

The worker at `0x00206938` saves fused r2 at stack +`0x10`, reference r1 at +`0x14` and the separate mask r3 at +`0x0c`. The [earlier reference loop](cp0-postfilter-reference-band-input.md) writes C+`0x1c` at `0x002069c4`, after taking a square root and multiplying by a single reciprocal. Then the interpolation call at `0x00206c4c` writes to the distinct bin gain array pointed to by C+`0x28`.

After that call, `0x00206c58..0x00206c68` restores the fused spectrum and mask pointers, reloads the destination pointer from C+`0x1c` and prepares the loop bounds. The math at `0x00206c6c..0x00206c88` rounds the imaginary square first, fuses the real square with its addition, and multiplies twice by the previously calculated **q=b32(1/(N−1))**. There is **no square root** on this second path. The pair cursor advances eight bytes; exactly one power word per bin is written back. Computing q² first or squaring a rounded magnitude is not generally equivalent.

```c
for (unsigned j = 0; j < N; ++j) {
    float base = fma32(fused[j].re, fused[j].re, b32(fused[j].im * fused[j].im));
    float P = b32(b32(base * q) * q);
    power[j] = P;
    float m = mask[j];
    masked[j] = b32(b32(m * m) * P);
    float c = b32(1 - m);
    complement[j] = b32(b32(c * c) * power[j]);
}
```

Here the writes to **power**, **masked** and **complement** are through C+`0x1c`, C+`0x20` and C+`0x24`, respectively. The complement branch reloads the newly stored power at `0x00206ca0`. It reads the saved original per-bin mask, not the C+`0x28` interpolation output. The first run gather uses complement at `0x00206cc0` and the second uses masked at `0x00206cd0`. The separate aggregate at `0x00206d26..0x00206d56` divides the sum of complement by the sum of **new power** plus epsilon over bins **[5,min(N,81))**. It does not divide by the old reference magnitude or sum the run ratios.

## Finite host example

Use synthetic N=6, reference pair **(3,4)**, fused pair **(1,2)** and mask **0.3**, rounded to binary32. Put the pair at bin 5 so it is the only term of the normal aggregate interval. This is a local arithmetic fixture, not a claim that the stock run layout accepts that geometry.

| Operation or destination | Exact binary32 word |
| --- | --- |
| q | `0x3e4ccccd` |
| C+`0x1c` before overwrite, scaled reference magnitude | `0x3f800000` |
| C+`0x1c` after overwrite, scaled fused power | `0x3e4ccccd` |
| Alternative: round q² first | `0x3e4cccce` |
| Alternative: square the rounded scaled magnitude of the fused pair | `0x3e4cccce` |
| C+`0x20` masked power | `0x3c9374bd` |
| C+`0x24` complement power | `0x3dc8b439` |
| Aggregate with overwritten denominator / stale denominator | `0x3efae147` / `0x3dc8b439` |

No new file spans or code roots, and no new inspection of parameter or coefficient contents. The [static verifier](../analysis/verify_cp0_postfilter_fused_power_workspace.py) checks the loop and the distinct uses of the same workspace.

```sh
python3 analysis/verify_cp0_postfilter_fused_power_workspace.py unpacked.bin
```

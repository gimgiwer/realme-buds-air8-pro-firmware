# Main RAM2: CP6 power wrapper on the finite spectral-gain path

English | [Русский](ram2-cp6-power-wrapper.ru.md) · [CP6 fill-to-gain handoff](cp6-spectral-fill-gain-join.md) · [Base-ten power core](ram2-base10-power-core.md)

On the ordinary CP6 spectral-gain path in stock **1.1.0.90**, a direct call reaches a RAM2 wrapper before the already documented power core. For a finite positive base, finite exponent and finite nonzero result, the wrapper returns that **same binary32 result word**, without another multiply, rounding or clamp. The check is local static arithmetic; special argument handling outside this domain is not interpreted here.

## Explicit caller and preserved result

The CP6 instruction at `0x00206c20` (file `0x0331dc`) calls the wrapper at `0x002ba0ec` (RAM alias `0x200ba0ec`). The caller has already placed the base 10 in s0 and the binary32 exponent in s1. The wrapper saves them in s17 and s16, respectively, at `0x002ba0f2` and `0x002ba0f6`. The call at `0x002ba0fa` reaches the shared core at `0x002ba22c`, whose separate RAM alias `0x200ba22c` was already a map entry. At `0x002ba100` the returned s0 word is copied to s18.

The wrapper reads a separate signed-byte control at `0x002ba104`. If it equals −1, `0x002ba10a` branches straight to the final return. Otherwise the ordinary ordered comparisons at `0x002ba10c..0x002ba12c` reach the local finite-word predicate for a positive base. The predicate receives the still-unmodified core result in s0, and a finite nonzero result reaches the same return through `0x002ba156..0x002ba164`. The return at `0x002ba14c..0x002ba154` moves s18 back to s0 and restores the frame. The control byte's meaning and value in an actual session are not inferred.

## What the local predicate checks

The leaf at `0x002ba0d0..0x002ba0e8` tests the raw word: it clears bit 31 and returns one if the resulting magnitude word is **strictly below** `0x7f800000`, else zero. This is classification of a binary32 representation, not an arithmetic operation on the result. It does not write s0 or select another power approximation. The following comparison with zero in the wrapper is a separate test.

For finite host controls, use synthetic exponents −1, 0, +1 and +2. The [core's explicit numerical branches](ram2-base10-power-core.md) divide one by the base, return one or the base itself, or square the base. The following exact words serve as the core inputs to the forwarding check; the checker considers the signed-byte shortcut and the ordinary checked return separately.

| Exponent with base 10 | Core result word | Wrapper result word |
| ---: | --- | --- |
| −1 | `0x3dcccccd` | `0x3dcccccd` |
| 0 | `0x3f800000` | `0x3f800000` |
| +1 | `0x41200000` | `0x41200000` |
| +2 | `0x42c80000` | `0x42c80000` |

## Map boundary

Seeding only the verified wrapper entry adds 338 conservative Main RAM2 instruction-candidate bytes in three half-open unpacked spans: `[0x00bb58,0x00bb72)`, `[0x00bb74,0x00bca2)` and `[0x0160b8,0x0160c2)`. The first span holds the predicate; the second holds the wrapper. The third is a bounded veneer reached by the static walk, not part of the ordinary finite-result forwarding proof. No data spans, other entry points, firmware execution or device measurements are claimed.

The [checker](../analysis/verify_ram2_cp6_power_wrapper.py) pins the stock image and witnesses the direct call, predicate, ordinary return and finite control words.

```sh
python3 -B analysis/verify_ram2_cp6_power_wrapper.py unpacked.bin
```

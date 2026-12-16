# Playback EQ: preset selection and coefficient installation

English | [Русский](eq-installation.ru.md) · [Coefficient preparation](eq-coefficients.md) · [Playback gain](audio-gain.md)

In **1.1.0.90** ordinary playback setup opens the hardware EQ path. Its update function applies the first accepted coefficient set, then holds off subsequent updates in a **single replaceable staging slot**. The update timer installs the last staged set, not every intermediate preset.

See also: [Hearing compensation in playback EQ](hearing-compensation-playback-eq.md).

See also: [Six-band EQ overlay and gain caps](xip-playback-six-band-overlay.md).

## Choosing the parameter pair

The builder at `0x0c1a82c0` takes two output buffers and a selector. It clears both **652-byte** parameter blocks. A selector in 0–3 directly indexes two four-pointer tables. A selector above 3 takes the fallback at `0x0c1a839a`: index 3 when `0x0c084830` returns true, or index 0 otherwise. That predicate compares another helper's return value with 2. A true result also redirects both pointer tables at `0x0c1a82fc..0x0c1a8304`.

| Selector | Primary record (default table) | Bands | Secondary record (default table) | Bands |
| ---: | --- | ---: | --- | ---: |
| 0 | `0x2c25332c` | 11 | `0x2c253d5c` | 3 |
| 1 | `0x2c2535b8` | 10 | `0x2c253fe8` | 3 |
| 2 | `0x2c253844` | 10 | `0x2c254274` | 3 |
| 3 | `0x2c253ad0` | 11 | `0x2c254500` | 3 |

The default pointer tables are `0x2c25478c` and `0x2c25479c`; the alternatives are `0x2c255c0c` and `0x2c255c1c`. **All eight corresponding record pairs are byte-for-byte identical** in this image. The alternate table choice alone therefore does not change the stored parameters. Optional additions to the primary output remain separate: the builder checks a combined count ≤39 before each of two append paths, at `0x0c1a8366` and `0x0c1a8380`. These indexes and counts do not name user-visible presets.

## When the installer takes the update

- Main playback setup calls `0x0c0b2adc` at `0x0c1a3a62` with second argument 1 and lane mask 3. The initialization branch writes the active byte at `0x200de0e9`; the teardown call at `0x0c1a3b5c` reaches its clear. Rate selection for compilation is not necessarily the stream rate: the compiler caller at `0x0c1a38d0` passes the playback rate and flag 1 to `0x0c0975d0`. For the exactly divisible 44.1/48/96/192 kHz inputs, it divides 24,000,000 by the selected integer divisor and returns **46,875 / 46,875 / 93,750 / 187,500**, respectively. These are design-path inputs, not measured audio sample rates.
- After compilation, the submit call at `0x0c1a3936` passes a pointer to the adjacent blocks at `0x20135974` and `0x20135d38`, and type 1. The entry at `0x0c0b2ac0` accepts this route only with a non-null pointer, type 1 and a nonzero active byte. It returns 4 for null or 1 for an inactive/wrong-type request.
- Accepted updates go to `0x0c0b29c0`. The routine always copies **1,928 bytes** into `0x200dd960`. If the holdoff flag `0x200de108` was clear, it clears pending byte `0x200de0fc`, copies the staging block to working storage at `0x200dd1d8`, sets holdoff and calls the apply path. During holdoff, it only replaces staging and sets pending.
- The timer callback at `0x0c0b2a48` consumes the single pending set and rearms. It applies the set only if the EQ is still active. With no pending set, it only clears holdoff. The timer allocation at `0x0c0b2e2c` points here and the initialization path at `0x0c0b2df4` converts input 50 to its timer interval. This is a static coalescing rule, not a measured transition time.

## From 24-byte slots to the hardware windows

The apply routine `0x0c0b26c0` checks the lane mask at `0x200c8f44`. For enabled lanes, `0x0c0b2618` copies selected records from the two 964-byte working blocks into per-lane scratch buffers, with a count limit per lane. The writer at `0x0c0b25c8` reads that halfword count from header +2. It walks 24 bytes per input band and 20 bytes per output band. For six 32-bit input words numbered W0–W5 after the header, **in increasing register address order** it writes `−W4, −W5, W1, W2, W0`; W3 is not copied. The negations occur at `0x0c0b25e0` and `0x0c0b25ee`.

| Previous bank flag `0x200de12c` | Lane 0 base | Lane 1 base |
| ---: | --- | --- |
| 0 | `0x40305400` | `0x40305590` |
| 1 | `0x40305000` | `0x40305190` |

After writing, the two branches update control register `0x40300258` and flip the software flag. This proves alternating hardware coefficient writes in the active update path. It does not identify physical left/right lanes or prove a particular preset executes on any listening session.

## Reproduce

Run `python3 analysis/verify_eq_installation.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_eq_installation.py) validates preset pointers and full-record equality, handoff and timer anchors, lane gates, MMIO destinations and writer order without executing firmware.

# CP8 PCM staging: aligned base, fixed clear, dense output planes

English | [Русский](cp8-pcm-staging-prefill.ru.md) · [Output layout](cp8-pcm-output-layout.md) · [Quantized PCM join](cp8-quantized-pcm-lane-join.md) · [Byte-fill shim](ram1-utilities.md)

The local utility uses two different sizes: a fixed per-lane byte count for clearing the PCM staging buffer and a dense, count-dependent spacing for the plane views used by the output packer. Both operations use the same staging base. Neither size alone states the size of the enclosing allocation.

## Setup and ordinary prefill

Let B be the utility object's address. The constructor clears exactly 60 bytes starting at B, passing byte value zero at `0x002061c6..0x002061ce`. Later it calculates the staging address `S = (B + 0x4b) & ~15` at `0x00206262..0x00206266` and stores it in object `+0x38` at `0x00206308` or `0x002063dc`. The two adjacent stores at `0x0020630a` and `0x002063da` save the separate sample count N in `+0x30`. On a word-aligned B, the possible S−B offsets are 64, 60, 72 and 68 bytes for B modulo 16 equal to 0, 4, 8 and 12, respectively. Thus the aligned staging base can start immediately after the cleared 60-byte object.

On the ordinary processing branch, `0x002065ba..0x002065c0` loads lane count L from `+0x14`, loads S from `+0x38`, and computes 15×L. The shift at `0x002065c4` multiplies by 256, giving the clear extent **3,840×L bytes**. The call at `0x002065ca` uses S, byte value zero and that extent. It does not read N to compute this clear. This is a work-buffer prefill, not an instruction to publish a silent output block.

## Same base, different stride

The call at `0x00206612` receives S from saved register sl at `0x0020660e` as its PCM work destination. Later `0x002066aa..0x002066ca` builds the lane views, beginning at the same S at `0x002066b4`: the distance from each view to the next is **4×N bytes**. In the two-lane case their addresses are S and S+4N, not S and S+3,840. The [packing report](cp8-pcm-output-layout.md) covers the independent width and planar/interleaved rules.

```text
fill_byte(S, 0, 3840 * lanes)
produce_local_pcm_into(S)
for j in 0 .. lanes-1:
    plane[j] = S + 4*N*j
```

These are the confirmed transitions of the local PCM buffer. The fixture starts from that finite, processed branch and does not model upstream input handling.

## Synthetic address and extent checks

For each of the four word-aligned base residues, the host test checks the exact two clear extents and untouched sentinels outside them. It then writes different signed sequences into two dense work planes before reading the views. One incorrect control substitutes the used PCM extent for the prefill; the other substitutes the fixed per-lane clear count for the plane stride.

| Synthetic N | Correct plane spacing, bytes | Two-lane bytes missed by shortened clear | Wrong second-view words |
|---:|---:|---:|---:|
| 240 | 960 | 5760 | 240 |
| 480 | 1920 | 3840 | 480 |
| 960 | 3840 | 0 | 0 |

At N=960 both mistakes happen to give the correct extents, so testing only that case would not distinguish the operations. The bytes are host fixtures, not a measured output or a claim that a particular operating mode was active. All 126 instruction-witness bytes were already mapped. No new data annotations or entry roots are added.

```sh
python3 -B analysis/verify_cp8_pcm_staging_prefill.py unpacked.bin
```

# Upper-RAM signed-16 capture ring: setup, append and reset

[Русская версия](upper-ram-voice-pcm-ring-append.ru.md)

Stock 1.1.0.90 fills the ordinary [local captured PCM ring](xip-local-pcm-worker.md) through upper-RAM code. The writer and reset use the same local record as the separately documented read-by-offset path. This account ends at the ordinary signed-16 capture buffer; it does not follow any codec, transport or other user of the generic ring routines.

## Exact call edges and record

| Capture operation | XIP call and veneer | Literal file offset / Thumb pointer |
| --- | --- | --- |
| Setup with backing address loaded and capacity 32,000 bytes | `0x0c1381bc` → `0x0c1b6320` | `0x19e32c` / `0x0035e39d` |
| Append the captured signed-16 words as bytes | `0x0c1379e8` → `0x0c1b5d60` | `0x19dd6c` / `0x0035e4d5` |
| Clear cursors and unread count | `0x0c137ffa` → `0x0c1b5950` | `0x19d95c` / `0x0035e67d` |

The setup reads its backing address from the word addressed by `0x2010f168` and requires it to be nonzero on this path. The record address is `0x2010f170` in all three calls. The initial storage writes (`0x0035e39c..0x0035e3b4`) set byte capacity and backing base, and zero the two byte indices and the unread byte count. The reset (`0x0035e67c..0x0035e684`) zeros only the indices and count. It leaves capacity and backing address unchanged and does not clear backing samples.

| Record offset | Meaning on the checked path |
| --- | --- |
| `+0` | Internal read byte index `R` |
| `+4` | Write byte index `W` |
| `+8` | Capacity `Cap` in bytes |
| `+0xc` | Unread byte count `Q` |
| `+0x10` | Backing address |

`R` here is the ring's internal read index. It is not the independent consumer cursor that the read-by-offset worker advances after accepting input; that worker can peek using its own offset.

## Nominal append arithmetic

The capture call passes a positive even byte count `n`, its original sample pointer and a **null** optional callback (`0x0c1379e0..0x0c1379e8`). For an initialized ring, the wrapper at `0x0035e4d4` compares `Cap−Q` with `n`. If there is enough room it appends without moving `R` and returns status 0. In the ordinary replacement case, with `Q >= n` and the checked null callback, it first consumes **n bytes**, not just the space deficit. The discard helper at `0x0035e45c` decrements `Q` and advances `R = (R+n) mod Cap` without copying them. The append then returns status 1. This is a replacement flag, not a byte count and not encoder output.

In either case, the ordinary append helper at `0x0035e3d8` increases `Q` by `n`, uses `Cap−W` to split the positive copy across the ring ends when needed, and advances the write index. With no wrap it performs one copy and adds `n` to `W`; on wrap it copies the tail and then the beginning and stores `n−(Cap−W)` as the new `W` (`0x0035e3fa..0x0035e42e`). That bit of buffer movement is independent of PCM amplitude math; it preserves the signed sample words.

## Bounded host examples

Start with an allocated 32,000-byte ring and an ordinary 640-byte signed-16 block, not a device capture. With `(R,W,Q)=(30760,31800,1040)`, the append copies 200 bytes at the tail and 440 bytes at the beginning. It leaves `(30760,440,1680)` and status 0. In the replacement example `(500,310,31810)`, free space is 190 bytes; it consumes the requested 640 bytes first, then appends 640 contiguous bytes. The final state is `(1140,950,31810)` and status 1. The check covers those defined states only and does not test a different callback, buffer owner or input format.

## Checked file spans

Six newly classified spans total 28 data bytes. Three proven veneer entries add 356 Thumb-candidate bytes in Main upper RAM, including reachable local helpers. These are conservative candidate bytes, not a hardware execution trace.

| Unpacked bytes | Witness |
| --- | --- |
| `0x11fadc..0x11fae0` | Same ring loaded just before the capture append |
| `0x120074..0x120078` | Same ring loaded just before reset |
| `0x1202b8..0x1202c0` | Address supplying the backing pointer and address of the record during setup |
| `0x19d95c..0x19d960` | Reset veneer pointer |
| `0x19dd6c..0x19dd70` | Append veneer pointer |
| `0x19e32c..0x19e330` | Setup veneer pointer |

```sh
python3 analysis/verify_upper_ram_voice_pcm_ring_append.py /path/to/unpacked.bin
```

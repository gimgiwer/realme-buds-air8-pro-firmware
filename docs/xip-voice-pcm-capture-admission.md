# Signed-16 capture admission, input gain and local read cursor

[Русская версия](xip-voice-pcm-capture-admission.ru.md)

The stock 1.1.0.90 signed-16 capture callback admits a block by visit count, applies a signed saturating gain, then [appends to the local PCM ring](upper-ram-voice-pcm-ring-append.md). A separate local consumer cursor can be adjusted to keep a fixed byte margin. This is only the ordinary local PCM path; no active mode, capture rate or hardware timing is inferred.

## When a block reaches the ring

The checked setup branch writes 1 to byte `0x2010b950` and zero to word `0x2010b94c` (`0x0c13824e..0x0c138264`). In the callback at `0x0c137974`, the local record byte `C+0x11=3` independently returns zero. Otherwise the gate path at `0x0c137984..0x0c1379a8`, for a positive ordinary byte count `N`, computes threshold `floor(16000/N)` and compares the **incremented** count against it. Strictly below the threshold it returns `N` immediately at `0x0c137ac0` without appending. Upon reaching it, that same callback clears the flag and count and continues; there is no one-call delay. This is a visit counter, not a byte accumulator or an observed mute interval.

For synthetic fixed byte counts 640 and 1920, the first admitted visits are 25 and 8 respectively, starting from count zero with the flag set. This checks integer division and the strict comparison, not that those sizes occur in a capture session. A non-null optional preprocessor can be called at `0x0c1379b4`; this page does not follow it or assume it is installed. Thereafter the callback uses the original pointer and byte count. The loop (`0x0c1379b6..0x0c1379d2`) reads `N>>1` signed halfwords, multiplies by 3 then 4, applies `SSAT #16` and writes each result back. For instance, −2731 and +2731 produce −32768 and +32767; −2730 and +2730 produce −32760 and +32760 exactly. The append receives those sample words and the original byte count at `0x0c1379e8`.

## Byte availability and the margin for the independent cursor

The checked availability path (`0x0c137942..0x0c137952`) reads the ring's write index `W` via `0x0c1b5900` → `0x0035e448`. The normal return reads offset `+4`; it does not change it. With an ordinary cursor `R` and the matching 32,000-byte capacity, the path computes `available=(W−R) mod Cap`. That cursor lives at `C+8`, separate from the ring writer's internal read index. When the local byte `C+2` is nonzero, after appending the callback tests `available+512 > Cap` (`0x0c137a7c..0x0c137a8c`). Only then does it write:

```text
R_next = (R + 512 - Cap + available) mod C[+0xc]
```

This is the stored expression at `0x0c137a92..0x0c137ab0`. When `C[+0xc]=Cap` as in the checked setup, it reduces to `(W+512) mod Cap`, leaving `Cap−512` bytes by the same availability calculation. In a synthetic example with `W=630`, `R=1000` and capacity 32000, availability changes from 31630 to 31488 as `R` becomes 1142. The guard does not change the writer or its backing buffer.

The separately documented [read-by-offset worker](xip-local-pcm-worker.md) calls `0x0c137b16` → `0x0c1b59a0` → `0x0035e5dc`. On the normal valid split-copy path it reads the byte capacity and backing pointer, copies the positive tail segment then the beginning, and does not advance either cursor. A host-only 640-byte peek at offset 31800 with writer at 600 reads 200 bytes then 440. The input offset remains 31800. That helper's normal status 0 is separate from the enclosing worker's return convention.

## Checked file spans

Four newly typed ranges total 36 bytes. The two upper-RAM target pointers were already documented; promoting them to conservative walk roots adds 156 candidate bytes confined to upper RAM. The walk does not continue past the already verified terminal calls into literal words. No adverse states or alternative paths were tested.

| Unpacked bytes | Witness |
| --- | --- |
| `0x11f968..0x11f970` | Availability path's local handle and ring addresses |
| `0x11fac8..0x11fad8` | Callback record, warm-up flag, visit count and optional preprocessor slot |
| `0x11fae4..0x11fae8` | Handle read before storing the adjusted local cursor |
| `0x1202d4..0x1202dc` | Setup's warm-up flag and visit count destinations |

```sh
python3 analysis/verify_xip_voice_pcm_capture_admission.py /path/to/unpacked.bin
```

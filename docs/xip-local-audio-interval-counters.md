# Main XIP local audio interval counters

English | [Русский](xip-local-audio-interval-counters.ru.md) · [Initial UI state](init-ui-audio-defaults.md#playback-and-call-timing-keep-separate-sentinel-bytes) · [Playback clock](playback-clock.md) · [Call PCM](call-audio.md)

Stock **1.1.0.90** has separate ordinary interval counters around local playback and call handling. These count classified intervals, plus a separate closing increment in the most recent classified tier or, on the one-observation path, the highest tier. They are not frame counts or measures of end-to-end delay. This pass ends at the local bookkeeping; it does not follow other users of these records.

## Setup and ordinary visit

The playback setup call at `0x0c1a88ae` reaches `0x0c08598c`; the call setup at `0x0c1a9790` reaches `0x0c085b30`. Both clear 28 bytes at their respective record W, zero a separate previous-visit word and put 255 in the last-tier byte. The code at `0x0c085998..0x0c0859b2` and `0x0c085b3c..0x0c085b56` then stores the converted current time at W+0. That session-start word is not the previous-visit word. These are startup writes, not live readbacks.

The guarded playback call at `0x0c102f7a` reaches `0x0c085a68`; two ordinary call sites at `0x0c100cfe` and `0x0c100f0c` reach `0x0c085be4`. Both use the previously established [system counter and rounded-millisecond conversion](ram1-audio.md) via `0x0c1b6290` and `0x0c1b63b0`. After the entry checks, if the previous converted time is zero, they write 255 to the tier byte and establish that previous time without incrementing an interval tier. Otherwise, each subtracts the old converted time from the new one and uses unsigned comparisons. The edges are inclusive at their upper bounds.

| Path | Tier 0 | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---:|---:|---:|---:|---:|
| Playback | ≤15,000 | 15,001–30,000 | 30,001–60,000 | 60,001–120,000 | >120,000 |
| Call | ≤15,000 | 15,001–30,000 | >30,000 | — | — |

The tier-specific writes at `0x0c085a8e..0x0c085a98` and `0x0c085c4e..0x0c085c58` increment a halfword at **W + 12 + 2 × tier**. The first path's final tier is compared against the literal **120,000**; the call path has no corresponding fourth or fifth tier. Both save the new previous timestamp and last tier on the accepted path.

## Teardown is a second increment, not a new interval

Playback teardown at `0x0c1a8c5a` reaches `0x0c0859e4`, and call teardown at `0x0c1a938a` reaches `0x0c085b74`. Both replace W+0 with the difference from the saved session start, not from the previous observation. On a tier other than 255, they increment the same tier counter again without computing a teardown-to-last-visit interval. If the last tier is 255 and the previous-visit timestamp is nonzero, a separate branch increments **the highest tier's same halfword**: playback W+20 (tier 4) at `0x0c085a4c..0x0c085a58`, call W+16 (tier 2) at `0x0c085bbc..0x0c085bc8`. Thus the top counter is not always evidence of an interval above its threshold. If no prior timestamp is set, teardown with tier 255 does not increment a tier. Duration comparisons at `0x0c085a0a..0x0c085a10` and `0x0c085b9a..0x0c085ba0` test the whole session's elapsed value against 3,000 **after** these local updates; they do not impose a minimum interval for counting.

```text
start(now):
    clear W[0 .. 28)
    previous = 0
    last = 255
    W.start_or_elapsed = now

visit(now):                         # nominal eligible call only
    if previous == 0:
        last = 255
    else:
        last = tier(u32(now - previous))
        increment_u16(W + 12 + 2*last)
    previous = now

finish(now):                        # after this record's start
    W.start_or_elapsed = u32(now - W.start_or_elapsed)
    if last != 255:
        increment_u16(W + 12 + 2*last)
    else if previous != 0:
        increment_u16(W + 12 + 2*highest_tier)
```

For synthetic converted timestamps, start each record at 1,000. Playback visits at 2,000, 17,000 and 47,001 yield unset, 0 and 2. Finishing at 50,000 leaves tiers **[1, 0, 2, 0, 0]** and W+0 = **49,000**. Call visits at 2,000, 17,001 and 47,002 yield unset, 1 and 2; the same finish leaves **[0, 1, 2]**. In the one-visit case (2,000) with finish at 2,500 the same arithmetic yields **[0, 0, 0, 0, 1]** for playback and **[0, 0, 1]** for call, even though no interval between visits had been calculated and elapsed is below 3,000. Starting and finishing without a visit leaves all counters zero.

## Checked file spans

These six half-open pools add **76 bytes**. Each word is directly loaded; the records at RAM addresses themselves are not added as image bytes. The local code witnesses are checked without adding mapper roots.

| File span | Representative loads, in word order | Little-endian words |
|---|---|---|
| `[0x06d9d8,0x06d9e4)` | `0x0c085992 / 0x0c085994 / 0x0c085996` | `0x200c831c / 0x200d2f14 / 0x200d2f10` |
| `[0x06da5c,0x06da68)` | `0x0c0859ee / 0x0c0859f0 / 0x0c085a4c` | `0x200d2f14 / 0x200c831c / 0x200d2f10` |
| `[0x06db00,0x06db10)` | `0x0c085a7a / 0x0c085a80 / 0x0c085a8c / 0x0c085aa2` | `0x200d2f10 / 0x0001d4c0 / 0x200d2f14 / 0x200c831c` |
| `[0x06db68,0x06db74)` | `0x0c085b36 / 0x0c085b38 / 0x0c085b3a` | `0x200c8334 / 0x200d398c / 0x200d3988` |
| `[0x06dbd8,0x06dbe4)` | `0x0c085b7e / 0x0c085b80 / 0x0c085bbc` | `0x200d398c / 0x200c8334 / 0x200d3988` |
| `[0x06dc6c,0x06dc78)` | `0x0c085bfe / 0x0c085c08 / 0x0c085c0a` | `0x200d3988 / 0x200d398c / 0x200c8334` |

```sh
python3 analysis/verify_xip_local_audio_interval_counters.py unpacked.bin
```

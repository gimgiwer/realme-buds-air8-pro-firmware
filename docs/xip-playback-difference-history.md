# Which difference reaches the playback clock controller?

English | [Русский](xip-playback-difference-history.ru.md) · [Clock correction](playback-clock.md) · [PID calculation](xip-playback-sync-records.md)

The local clock controller uses **three different quantities**. The mean of the magnitudes filters new observations. The signed mean selects the update mode. The PID input uses the **current signed observation**, not either mean. This distinction matters when the observations alternate in sign.

See also: [Playback clock differences: two calculations and their uses](xip-playback-clock-differences.md).

See also: [Playback and calls: local interval counters](xip-local-audio-interval-counters.md).

## One observation, two running statistics

The call at `0x0c126296` enters `0x0c126b58`. The update branch requires bit 1 of the word at sync state S=`0x20105558` plus `0x90`. The getters at `0x0c125564`, `0x0c12556c` and `0x0c125574` return D=`0x201051b8`, A=`0x20105160` and B=`0x2010518c`. The worker clears the status word and sets byte S+0x89. Below, d is the signed word at D+0x14, assumed stable during this local step. The reconstruction covers ordinary counts and sums that fit, not every branch of the surrounding synchronization state.

If S+0x88 is clear, `0x0c126dd0..0x0c126e1e` sets it, zeros the accepted count and rejection streak, stores |d| and d as the two statistics, snapshots the fields from B and fills **all ten** history words with d. Filling ten words does not advance the count to ten. The initial branch can take a separate correction when |d| exceeds 50. It does not go straight through the ordinary ten-entry average.

For subsequent visits, `0x0c126bfe..0x0c126c7a` and `0x0c126f8c..0x0c126fb2` implement the following steps:

```text
if abs(abs(d) - mean_magnitude) >= 800:
    streak += 1
    if streak > 3:
        streak = 0
        check_follow_up_flag()
    skip_history_and_pid()
else:
    streak = 0
    history[count % 10] = d
    count += 1
    n = min(count, 10)
    mean_magnitude = sum(abs(v) for v in history[:n]) // n
    signed_mean = trunc_toward_zero(sum(history[:n]) / n)
```

The ring occupies S+0x50 through S+0x74 inclusive. The count is at +0x78, the two means at +0x7c and +0x80, and the streak at +0x84. Indexing uses the **previous** count; averaging uses the **new** count. The fourth consecutive rejection resets the streak and tests the byte at `0x201055f0` for exactly 1 before calling the extra helpers at `0x0c12700a..0x0c127012`. It does not automatically invoke them.

Synthetic example: prime with 19, then accept the pair −61, +60 five times. The absolute mean is 60 but the signed mean is **0**, since −5/10 truncates toward zero. At that point ±860 are rejected and +859 is accepted. With no intervening external action, +859 replaces −61 at index 0, yielding 140 and 91. Neither threshold is specified here in physical time units.

## Why the two modes behave differently

The helper at `0x0c126600` can change mode only once the accepted count reaches ten. Mode 1 becomes 2 for a signed mean in [−30,30]; mode 2 becomes 1 for magnitude at least 60. Both changes reload the **same PID gains**. The difference is in the caller: mode 2 needs the unsigned word difference Δ = B.u32[+4] − S.u32[+0x48] to exceed 199 at `0x0c126ca2..0x0c126ca6`. Mode 1 calculates the same Δ but joins at `0x0c126caa` without that comparison, via `0x0c127018..0x0c127022`.

The selected path refreshes the B snapshot **before** the calls at `0x0c126cee` and `0x0c126cf8`. Both calls must return nonzero to reach the calculation. The offsets below are byte offsets. The products in the denominator retain their low 32 bits. For a positive denominator and ordinary finite values, `0x0c126d02..0x0c126d36` gives:

```text
m = B.u8[+0x11] if A.u8[+0x11] != 0 else 1
den = u32(u32(m * B.u16[+0x0e]) * Δ)
x = f32(f32(d) * f32(0.000001))
e = f32(f32(x * f32(A.u32[+8])) / f32(den))
PID(S + 0x24, e)
```

In particular, A selects whether to use the byte from **B**. With d=−75, A's word 48000, B's halfword 240, B's byte 2 and Δ=200, the input words are `0xb89d4951` for a zero selector and `0xb81d4951` for a nonzero selector. These are arithmetic examples, not measured drift. The initial correction instead uses a separate ±0.006 limit about the reference at `0x0c126f22..0x0c126f3a` and `0x0c126fb4..0x0c126fc6`, not the ordinary PID clamp.

## Checked file spans

The [checker](../analysis/verify_xip_playback_difference_history.py) verifies the four direct calls, the instruction paths, and **192 bytes** in 48 independently addressed words:

| Unpacked ranges | Role |
| --- | --- |
| `[0x0e9304,0x0e9308)`, `[0x0eac0c,0x0eac20)` | Context read on holdoff and the separate timer helper's literal pool. |
| `[0x10d568,0x10d56c)`, `[0x10d570,0x10d574)`, `[0x10d578,0x10d57c)` | D, A and B. |
| `[0x10e68c,0x10e6a4)`, `[0x10ee5c,0x10eea8)`, `[0x10f028,0x10f044)` | State, gains, signed division by ten, scales and diagnostic arguments. |
| `[0x10f6e4,0x10f6f4)`, `[0x10f6fc,0x10f700)`, `[0x10f714,0x10f718)` | Setter, getter and positive-only decrement of the **separate** holdoff word at `0x200cda48`. |
| `[0x19e0cc,0x19e0d0)` | Shared terminal veneer destination. |

The walker adds the history update and three holdoff helpers as roots, and stops after the specific call at `0x0c102c08` through the [verified non-returning helper](cp0-tail.md). It therefore does not decode the following timer literals as instructions. **Reproduce:** `python3 -B analysis/verify_xip_playback_difference_history.py unpacked.bin`. No firmware or hardware was run.

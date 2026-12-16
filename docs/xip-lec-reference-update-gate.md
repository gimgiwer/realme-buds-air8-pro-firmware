# Local voice LEC: reference statistic and update gate

English | [Русский](xip-lec-reference-update-gate.ru.md) · [Cross-spectrum update and cancellation](cp0-cross-spectrum-cancellation.md) · [Stock voice-DSP presets](ram1-voice-dsp.md) · [Complex-bin RMS](cp0-audio-utilities.md)

On the checked ordinary path in stock **1.1.0.90**, the Main LEC reference statistic decides whether to update the CP cross-spectrum state. Two branches update a running level and return zero. The upper branch returns one without updating that level. All of these are local signal calculations; no microphone layout or measured cancellation is inferred.

## Stock state and how the decision receives its input

The [ordinary LEC setter](cp0-cross-spectrum-cancellation.md) at `0x0c106924` uses the fourth field of the stock six-word preset as a level input. For finite accepted levels, `0x0c10695e..0x0c10696a` divides by 20, multiplies by the stored binary32 ln(10) and calls the established finite exponential helper. The local initializer at `0x0c105c50` then writes these four words into the state beginning at LEC object +`0x14`:

| Offset in local gate state | Role | Stock input |
| --- | --- | --- |
| +0 | Upper/lower multiplier G | 2 |
| +4 | Base level P | From −60 via the level map |
| +8 | Retention α | Binary32 about 0.95 |
| +`0x0c` | Running level T | Initially the same as P |

With the stock −60 input, the finite [RAM2 log/exp model](ram2-pcm-log-exp.md) gives initial word `0x3a83126e`, close to 0.001. At `0x0c1069ec` the local process passes the reference buffer and N to `0x0c105c64`. For ordinary finite pairs and N greater than one the routine calls `0x00207fa0` to get RMS over **all N pairs, indices 0 through N−1**. The square-root denominator is separate: it uses **2(N−1)** at `0x0c105c84..0x0c105ca4`, not the RMS divisor N. With `RN32` representing one binary32 rounding, the compared value is `X = RN32(RMS * RN32(1.46f / sqrt32(2*(N-1))))`, using the actual stored 1.46f word.

## The two tracking updates and the upper decision

In the ordinary finite model with positive G and T, the branch order is:

```text
if X < T:
    U = max(X, RN32(P/G))
else if X >= RN32(G*T):
    return 1                     # do not change T
else:
    U = min(X, RN32(P*G))
T = fma32(alpha, T, RN32(U * RN32(1-alpha)))
return 0
```

The lower comparison is at `0x0c105ca8`; the upper comparison is at `0x0c105ce4`. Equality with the upper threshold returns one. Equality with T uses the upper comparison, not the lower update. A signed lower comparison therefore does not imply a symmetric clamp: the lower update has a **floor**, the middle update has a **ceiling**. The stores at `0x0c105cd4` and `0x0c105d10` are on the two zero-result branches only.

The Main caller stores the returned byte at `0x0c1069f6`. A nonzero result triggers the first CP worker at `0x0c106a14`; the subsequent cancellation worker at `0x0c106a2c` is separate and can use existing statistics when an update is skipped. Returning zero is not a request to zero the PCM.

## Finite host controls

For three equal real-only bins, RMS is their common amplitude and the extra square-root denominator is exactly 2. Use synthetic P=1, G=2 and the stock α:

| Amplitude | Old T | Returned flag | New T, binary32 word |
| ---: | ---: | ---: | --- |
| 0.5 | 1 | 0 | `0x3f79999a` |
| 2 | 1 | 0 | `0x3f82f1aa` |
| 4 | 1 | 1 | `0x3f800000` |
| 4 | 2 | 0 | `0x40000000` |

The first and last rows visibly exercise the floor and ceiling. The checker separately tests exact equality at T and at the upper threshold. These are synthetic inputs to the local decision, not a reconstruction of actual microphone values.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0edd20,0x0edd24)` | Binary32 statistic scale, approximately 1.46. |
| `[0x0ee98c,0x0ee994)` | Finite level-range bound and binary32 ln(10) used by the setter. |
| `[0x19d47c,0x19d480)` | Thumb destination of the finite exp veneer. |
| `[0x19d7ec,0x19d7f0)` | Thumb destination of the local complex RMS veneer. |

The already typed square-root veneer is reused and not counted. The [checker](../analysis/verify_xip_lec_reference_update_gate.py) pins the stock image, ordinary numerical branches, 20 new literal bytes and finite host examples. No new roots or firmware execution.

```sh
python3 -B analysis/verify_xip_lec_reference_update_gate.py unpacked.bin
```

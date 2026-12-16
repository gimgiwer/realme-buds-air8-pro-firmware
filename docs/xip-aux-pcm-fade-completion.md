# Local auxiliary PCM gain: fade completion

English | [Русский](xip-aux-pcm-fade-completion.ru.md) · [Prompt stream lifecycle](xip-prompt-stream-lifecycle.md) · [PCM gain processor](xip-prompt-playback-fade.md) · [Prompt half-buffer callback](xip-prompt-sample-worker.md)

Stock **1.1.0.90** checks auxiliary fade completion **after** processing a local PCM block. It notifies a waiting thread on the third qualifying pass after a reset to zero, not the third arbitrary callback or a fixed time delay. This is the consumer of the timing and target request already documented on the prompt stop path.

## PCM block first

Two local playback paths invoke the auxiliary wrapper at `0x0c1a41a8`. The call sites `0x0c1a5914` and `0x0c1a59d2` follow the respective half-buffer callbacks at `0x0c1a590a` and `0x0c1a59b6`; the latter is the checked prompt route. The calls pass the same PCM half-buffer pointer and its byte count. The latter site passes direction 0 explicitly.

The wrapper selects a stream record from `0x201364b4 + 96 * stream + 48 * direction`. It processes PCM only if both stream bytes +`0x18` and +`0x1a` are nonzero. Its +`0x1b` layout byte selects the pointer-array call at `0x0c1a421e` when nonzero, or the interleaved call at `0x0c1a4252` otherwise. Both use the auxiliary handle at +`0x20`, not the primary gain handle. They join before the waiter check at `0x0c1a422e`.

## Completion predicate

When the waiter word at stream +`0x1c` is nonzero, `0x0c1a4234` asks the gain-record helper at `0x0c0e0cc4` about **that same** auxiliary handle. For an allocated handle, the helper first checks that the finite active target equals the requested target (+`0x18` versus +`0x1c` in the gain record), and that active and requested timing agree (+`0x2c` versus +`0x30`). A mismatch returns false without applying the mode-specific test.

| Gain mode on the checked finite path | Completion rule after both equality tests |
| --- | --- |
| 0, 1 or 2 | True when the signed step index at +`0x0c` has reached the step limit at +8, or the limit is zero. |
| 3 or 4 | True only if the magnitude of the binary32 difference between current gain at +`0x10` and active target is strictly less than the binary32 value `0x358637bd` (approximately 0.000001). |

The second branch performs a rounded subtraction, takes its absolute value and tests it at `0x0c0e0d1e`. A host fixture with target zero and current-gain words `0x358637bc`, `0x358637bd` and `0x358637be` gives true, false and false. Equality with the tolerance does not count.

## What advances the waiter counter

At `0x0c1a423a..0x0c1a4242`, a true result increments the stream's word +`0x24`, saves it, and compares the new count unsigned with 2. A false result skips the increment and does **not** reset the count. If the count is greater than 2, the tail at `0x0c1a4258..0x0c1a4264` passes the waiter and mask `0x8000` to the local flag helper. This tail does not clear the waiter; the separate request-and-wait path clears it. Any further qualifying passes while a waiter remains can take the same signaling branch.

For a synthetic mode-0 limit of 112 and successive step readings `[111, 112, 111, 112, 112]`, the counter values are `[0, 1, 1, 2, 3]`. With a present waiter, only the fifth call in this fixture signals. The odd progression deliberately tests that a failed predicate does not erase the previous qualifying count. It is not a trace of stock playback or its timing.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0c8d30,0x0c8d38)` | Gain-slot bank pointer and strict binary32 completion tolerance. |
| `[0x18c268,0x18c26c)` | Stream-record bank pointer loaded by the auxiliary processor. |

The [checker](../analysis/verify_xip_aux_pcm_fade_completion.py) verifies the pinned stock image, 12 newly typed bytes, ordinary local call and branch witnesses and finite host fixtures. No new walker roots; no firmware execution or device measurements.

```sh
python3 -B analysis/verify_xip_aux_pcm_fade_completion.py unpacked.bin
```

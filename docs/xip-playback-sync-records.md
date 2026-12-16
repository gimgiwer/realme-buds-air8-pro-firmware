# Local playback sync: mutex records and PID rounding

English | [Русский](xip-playback-sync-records.ru.md) · [Playback clock control](playback-clock.md) · [Other mutex attribute records](xip-peripheral-data.md)

The stock image gives the local audio analysis and audio sync paths separate mutex records and handle slots. The playback correction then uses a specific binary32 sequence, including fused operations, not interchangeable expressions from the real-number PID formula. This pass concerns local state and arithmetic, not radio synchronization accuracy or a measured audio result.

See also: [Playback synchronization: history and PID inputs](xip-playback-difference-history.md).

See also: [Audio analysis: why 1,000 skips the timer start](xip-audio-analysis-timer.md).

## Two records and the state they guard

The setup routine at `0x0c1201dc` calls the analysis initializer at `0x0c120272` and the sync initializer at `0x0c120276`. Both check whether their handle is null before passing a static record to the same create wrapper at `0x0c1acce8`. The two four-word records contain a flash name pointer, raw attribute word `0x0b`, and two zero words for the optional control-block pointer and size fields. The initializer paths do not share the returned handle.

| Local path | Name string in file | Attribute record in file | Create call and handle slot |
| --- | --- | --- | --- |
| Analysis | `0x207bc4`, `ibrt_audio_analysis_mutex` | `0x207be0` | `0x0c125b2c`; store at `0x0c125b32` to `0x201051d4`. |
| Sync | `0x207c04`, `ibrt_audio_sync_mutex` | `0x207c1c` | `0x0c12687a`; store at `0x0c12687e` to `0x20105524`. |

On the analysis setup path, the acquire call at `0x0c125af6` passes that handle and the raw wait word −1. Before release at `0x0c125b22`, it zeroes 24 bytes at `0x201051b8`, 44 at `0x20105160`, another 44 at `0x2010518c`, and the byte at `0x201051d0`. These writes cover `[0x20105160, 0x201051d1)`; they do not include the handle slot. The independent object's creation on one side of that path is outside this trace.

In the sync initializer, the acquire at `0x0c126814` also uses wait word −1. The store at `0x0c12681a` clears the word at sync state +`0x90`, and release follows at `0x0c12681e`. Several ratio and PID-history stores precede this acquire, so this bracket does not establish that the entire initializer holds the mutex. The code only establishes the calls and stores, not observed contention or a guaranteed acquisition result.

## Exact binary32 PID order

The call at `0x0c126d36` enters `0x0c10174c` with the PID substructure at sync state +`0x24`. Relative to that substructure, gains are at offsets +`0x00`, +`0x04`, +`0x08`; the old error words are at +`0x10` and +`0x14`, and the old output is at +`0x18`. The arithmetic at `0x0c101760..0x0c10178c` has the following order for finite data. `f32` denotes a binary32 result.

```c
float p = f32(e - old_e);
float d = f32(fmaf(-old_e, 2.0f, e) + older_e);
float a = f32(ki * e);
a = fmaf(kp, p, a);
a = fmaf(kd, d, a);
float y = f32(a + old_y);

pid->current_error = e;           // +0x0c
pid->previous_error = e;          // +0x10
pid->second_previous_error = old_e; // +0x14
pid->previous_output = y;         // +0x18

float q = fmaf(0.5f, y, old_q);
float upper = f32(reference + upper_offset);
float lower = f32(reference + lower_offset);
float corrected = q > upper ? upper : (q < lower ? lower : q);
```

The helper actually stores `e` in both first error fields before finishing the arithmetic; the earlier values have already been loaded. The caller at `0x0c126d4e` uses fused multiply-add for the half-step and at `0x0c126d5e` stores the provisional ratio before applying the bounds. The upper comparison is at `0x0c126d56`, and the lower comparison at `0x0c126fd0`. For finite values an exact endpoint is retained. The bounds are rounded sums around the reference; the code does not clamp the input error.

With stock initial gain words `0x3e800000`, `0x3b03126f` and `0x3ecccccd`, take synthetic e and old_e both `0x3c23d70a`, older_e `0x3a378034`, and old_y `0x3b449ba6`. The checked order gives `0xba378034`. Rounding the proportional and derivative products before adding instead gives `0xba378038`. These are exact binary32 arithmetic examples, not measured error or drift.

## Byte evidence

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x10db48, 0x10db4c)`, `[0x10db50, 0x10db64)` | Analysis handle, four guarded reset targets and the attribute pointer. |
| `[0x10e884, 0x10e888)`, `[0x10e8b0, 0x10e8b4)` | Sync handle and attribute pointers. |
| `[0x207bc4, 0x207bde)`, `[0x207be0, 0x207bf0)` | Analysis name with NUL and its 16-byte attribute record. |
| `[0x207c04, 0x207c1a)`, `[0x207c1c, 0x207c2c)` | Sync name with NUL and its 16-byte attribute record. |

These ranges add 112 typed data bytes. The two bytes of alignment after each name are excluded. Run `python3 -B analysis/verify_xip_playback_sync_records.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_sync_records.py) verifies the pinned image, ordinary call and literal witnesses, and exact rational models of the binary32 example. It does not execute firmware or access a device.

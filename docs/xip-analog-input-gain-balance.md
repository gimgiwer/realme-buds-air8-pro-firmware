# Main XIP: analog input steps and digital capture compensation

[Русский](xip-analog-input-gain-balance.ru.md) · [Existing analog step tables](xip-layout.md#two-different-input-gain-mechanisms) · [Capture and playback gain](audio-gain.md)

The ordinary local input-gain path chooses a discrete analog step, then hands the **difference from the selected default** to the digital capture gain. These are stored values and software arithmetic in stock 1.1.0.90. They do not measure analog gain, identify microphone inputs or expose a user-facing adjustment.

## Two different values: requested and selected

Local audio call sites at `0x0c0af3ba`, `0x0c0af3d0` and `0x0c0af3e4` reach the same input-gain wrapper `0x0c0a434c`, which forwards to `0x0c0a394c`. On the ordinary enabled path at `0x0c0a3958..0x0c0a3964`, the helper forms a signed-byte request by dividing its signed operand by four **toward zero**, then adding 9. This describes the internal arithmetic; the operand is not a consumer volume slider or a measured level.

For the ordinary per-input update at `0x0c0a39b6..0x0c0a39c8`, the mutable byte stores the **request**, not the selected ladder value. If that request is unchanged, the update branch skips it. Otherwise the helper stores the new request and compares it with the default byte. The existing ladder function `0x0c0a3814` turns either value into an index for −9, −6, −3, 0, 3, 6, 9 or 12. It chooses the nearest step between adjacent entries and returns an end index outside the ladder. For integer requests, the intervening half-integer midpoints are not ties.

## Offset reaches the digital capture path

For a changed ordinary request different from its default, the helper selects **both** indices at `0x0c0a39ca` and `0x0c0a39d2`, looks up both selected steps and subtracts **default minus request** at `0x0c0a39de`. It passes that signed difference to digital-offset helper `0x0c09f2d8` from `0x0c0a39e6`, before the analog update call at `0x0c0a39ee`. Equality with the default uses explicit offset 0 at `0x0c0a3a3e`; the ordinary default-restore branch also supplies zero at `0x0c0a3a20`.

The digital helper saves the offset byte, updates the state indicating whether an offset contributes, and reevaluates stored base steps through the capture-gain routine at `0x0c09f324`. On its offset-enabled path, `0x0c09c5a2..0x0c09c5b2` adds the stored byte to the base digital step and sign-extends the result before the usual conversion and limits. It is not replacing the separate capture-volume table or the playback gain.

```c
// Local signed steps, for an ordinary changed request.
request = signed8(9 + trunc_div(q, 4));
reference_step = nearest_step(stored_default);
selected_step = nearest_step(request);
digital_offset = reference_step - selected_step;

// Normal signed capture gain arithmetic, before its limits/conversion.
effective_digital_step = signed8(base_digital_step + digital_offset);
```

For a synthetic internal operand q=−20, the request is 4 and its selected analog step is 3. With default step 9, the digital offset is +6. A synthetic base digital step of 6 becomes 12: the ideal sum is 3+12, the same as the reference sum 9+6. This is the intended algebra of the two steps when the digital branch is active and not limited, not a claim that the hardware reproduces that sum exactly.

## What follows the gain table

The next linked data is not another ladder. The ordinary codec-open routine `0x0c0a509c` loads a creation record at `0x0c0a50da` and passes it to the common wrapper at `0x0c0a50dc`. Its first word points to the exact string `codec_mutex`; the other words are `0x0000000b`, zero and zero. These are name and attribute data, not controls or gain settings. The existing [codec-open analysis](xip-codec-hal-labels.md#clock-diagnostics-and-stream-state) describes the surrounding open path.

The local five-word pool is read at `0x0c0a50a6`, `0x0c0a50c2`, `0x0c0a50da`, `0x0c0a50e8` and `0x0c0a50ea`: open state, handle storage, mutex record and two diagnostic pointers, respectively. A separate terminal call at `0x0c0a50ee` goes through `0x0c1b60c0` to the known non-returning diagnostic. The following alignment halfword is not part of the data span. The classification applies to this local continuation only.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x087348,0x087350)` | Digital-offset byte-array and active-state pointers. |
| `[0x08ba4c,0x08ba58)` | Default, requested-value cache and ladder pointers. |
| `[0x08d0f4,0x08d108)` | The five codec-open state, handle, creation and diagnostic pointers. |
| `[0x1c1b64,0x1c1b70)` | Exact NUL-terminated `codec_mutex` name. |
| `[0x1c1b70,0x1c1b80)` | Four-word mutex creation record. |

These ranges add 68 typed bytes. The earlier ladder and default bytes are not counted again. Run `python3 -B analysis/verify_xip_analog_input_gain_balance.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_analog_input_gain_balance.py) pins the stock instructions and literals and checks synthetic arithmetic without running firmware.

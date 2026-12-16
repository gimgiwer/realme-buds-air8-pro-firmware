# Local playback: primary and auxiliary gain-slot lifetime

English | [Русский](xip-playback-gain-handle-lifecycle.ru.md) · [Local stream lifecycle](stream-lifecycle.md) · [Software gain route](xip-playback-software-gain-route.md) · [Auxiliary fade completion](xip-aux-pcm-fade-completion.md)

On the checked successful direction-zero path, stock **1.1.0.90** creates two local software gain slots during stream open. The primary slot starts at zero while the auxiliary slot starts at unity. Both use the same configured rate, width and lane count, but have separate targets and progression. This is in-image state setup, not an audio measurement.

## The two successful requests

The ordinary open call site at `0x0c1a4f6e` forwards the rate, width, lane count, layout byte and mode 2 to `0x0c1a3cc0`. That routine selects the stream record at `0x201364b4 + 96 * stream + 48 * direction`. On the checked path it calls the same gain-slot constructor `0x0c0e0b04` twice, at `0x0c1a3d14` and `0x0c1a3d5e`. Both requests carry the time word 20. The second explicitly supplies mode 2 regardless of the passed primary mode.

| Request | Initial gain | Stream handle field | Immediate target action |
| --- | ---: | --- | --- |
| Primary | 0.0 | +`0x14` | Select the smaller of the rounded product of stream base × request factor and the cap. Write it as the **requested** target at `0x0c1a3d3a`. |
| Auxiliary | 1.0 | +`0x20` | Keep the constructor's unity target until a later request. |

For the first request, base, factor and cap come from stream +8, +`0x0c` and +`0x10`. Setting the requested target does not immediately replace the current gain. After both successful calls, `0x0c1a3d6c..0x0c1a3d7a` clears the auxiliary bookkeeping, saves the layout and lane count and sets stream +`0x18` to 1. This is separate from the constructor's occupancy word.

## Slot contents and initial position

The constructor scans twenty 104-byte records starting at `0x200de27c` in order and selects the first record with a zero occupancy word. It asks the local fill shim to clear that record at `0x0c0e0b48`, then sets its first word to 1 and returns a one-based handle on the normal mode-2 path. The current, starting, active-target and requested-target gain fields are all seeded from the initial gain before the separate primary target setter.

The constructor computes the initial step limit by converting the low signed product of rate × time word to binary32, dividing by 1,000, adding 0.5 and truncating to a signed integer. At `0x0c0e0b9a` it writes the result to **both** limit +8 and position +`0x0c`. Positions therefore start at the limit, not at zero; a later [gain update](xip-pcm-gain-curves.md) can start a new progression.

For a host-only example with occupied handles 1 and 3, the two requests get handles 2 and 4. With rate 16,000 and time word 20, both positions and limits are 320. For a synthetic base 0.75, factor 0.75 and cap 0.5 the primary requested target becomes 0.5 while its current gain remains zero at setup; the auxiliary slot's corresponding gains are 1.0. These inputs are controls, not evidence that the default base or cap takes these values.

## Local close

On the ordinary close path, `0x0c1a5630` calls the release wrapper `0x0c1a3da4`. For an enabled direction-zero record it clears enable-related state, releases the primary handle at `0x0c1a3dea` and then releases a nonzero auxiliary handle at `0x0c1a3e46`. The gain-slot release helper `0x0c0e0c34` clears the slot occupancy word; this is **not** a full record clear. The wrapper clears the corresponding saved handles. No unrelated allocator or device state is inferred.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0c8c18,0x0c8c1c)` | Slot bank pointer in the gain constructor. |
| `[0x0c8c48,0x0c8c4c)` | Same bank pointer in the release helper. |
| `[0x18bda0,0x18bda4)`, `[0x18be50,0x18be54)` | The stream bank read by the two-slot open and close wrappers. |

The [checker](../analysis/verify_xip_playback_gain_handle_lifecycle.py) pins the stock image, ordinary instruction witnesses, four new literal words and the finite example. No new walker roots or firmware execution.

```sh
python3 -B analysis/verify_xip_playback_gain_handle_lifecycle.py unpacked.bin
```

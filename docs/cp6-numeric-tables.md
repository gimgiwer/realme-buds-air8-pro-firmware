# CP slot 6: where the LLAC rotation tables come from

English | [Русский](cp6-numeric-tables.ru.md) · [Stored coefficient windows](cp6-coefficients.md) · [Transform code](cp6-dsp-code.md) · [Slot-6 data](codec-data-map.md)

In firmware **1.1.0.90**, the LLAC MDCT path uses two different sources of coefficients. Its synthesis windows are [read from the image](cp6-coefficients.md). Its **pre- and post-rotation tables are generated during setup**. The second finding identifies one stored scalar, not another stored window or a new range in CP data 6.

See also: [LLAC synthesis state and scalars](cp6-synthesis-state.md).

## Setup writes the two arrays

The calls from `0x00208426` and `0x0020844e` pass the transform length N and the per-channel object at `+0xf70` into `0x00208258`. That routine checks that N is even, stores N at offset zero, then obtains the two buffer addresses from slots 13 and 14 of the work-pointer array via `0x00208728`. The object keeps these addresses at `+4` and `+8`.

For the positive lengths considered here, the loop at `0x002082a0..0x0020830e` writes one pair of binary32 values per array and iteration, at byte offsets `8*i` and `8*i+4`. It starts at i=0 and stops at i=N/2. With the arithmetic below, each row represents a complex rotation. The formulas describe the angle calculation; they do not imply that the library returns mathematically exact sine or cosine in binary32.

| Array | Angle θ for index i | Stored order | Store instructions |
| --- | --- | --- | --- |
| Pre-rotation, object +4 | `−π × (i + ¼) / N` | `(cos θ, sin θ)` | `0x002082ce`, `0x002082e6` |
| Post-rotation, object +8 | `−π × i / N` | `(cos θ, sin θ)` | `0x002082fa`, `0x0020830a` |

For N=220 this yields 110 pairs or **880 bytes per array**; for N=240, 120 pairs or **960 bytes per array**. These sizes count runtime writes, not bytes added to the image map. The cosine call goes via `0x0020d228` to `0x0c1b2f28`; the sine call goes via `0x0020d2a8` to `0x0c1b2fb0`. Their short-angle paths reach a cosine leaf that returns 1 for tiny inputs and a sine leaf that returns the input for tiny inputs and has a cubic coefficient of −1/6.

## The transform reads those same arrays

At `0x00200c00` the channel worker passes its `+0xf70` object to `0x002064d0`; the call at `0x002064e6` then reaches `0x002039a8`. The load at `0x002039b8` obtains both buffer addresses from object `+4` and `+8`. The first pair is read at `0x002039fc` and `0x00203a04` for pre-rotation. Both mixed-radix paths rejoin at `0x00203a96`; the instruction at `0x00203a98` then selects the other buffer, which is read at `0x00203aa6` and `0x00203aaa`. The existing **window** pointer is a separate argument loaded from context `+0x48`.

## Stored scalar and byte-map boundary

The load at `0x0020829c` takes the angle multiplier from `0x00208330`, unpacked half-open file interval **`[0x0348ec,0x0348f0)`**. All four bytes are the little-endian binary32 representation of −π. The preceding diagnostic call at `0x0020832c` is to the same [terminating diagnostic routine](cp6-dsp-code.md) at `0x002bc7f0`. Stopping fall-through at this exact callsite removes 16 false Thumb candidate bytes, `[0x0348ec,0x0348fc)`, in the slot-6 walk. Only the four bytes of −π are annotated here; the three adjacent address words are not classified by this pass.

No new extent was established in the unclassified CP data 6 spans. Adjacency to the known window or a regular-looking run of values is not proof of a consumer. This does not claim that those spans are empty or unused.

**Reproduce:** `python3 -B analysis/verify_cp6_numeric_tables.py unpacked.bin` with Capstone 5. Add `--ranges` for the one verified annotation. The [checker](../analysis/verify_cp6_numeric_tables.py) confirms the image digest, storage scalar, array bounds and static producer-to-consumer edges. It does not execute the decoder.

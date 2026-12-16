# Local voice PCM: peek, wrap and cursor advance

English | [Русский](xip-local-pcm-worker.ru.md) · [Voice capture and encoding](voice-audio.md) · [Media worker labels](xip-media-worker-labels.md)

In **1.1.0.90**, `app_ai_voice_get_pcm_data` (`0x0c137ae8`) takes an **absolute byte offset inside the PCM ring**. It is not a displacement from a shared read index. On the ordinary copy path it peeks without consuming the ring. The task advances its own cursor later, after a nonzero compressor return, and uses the separately reported **input PCM byte count**, not the encoded byte count.

The pseudocode describes ordinary task inputs and separates the two cursor operations. It combines two checked Thumb routines for the availability check and the peek, and omits the copy helper's redundant zero-length second call for a contiguous span. The helper and outer getter have different return conventions.

```c
// Ordinary task-side path: initialized ring, valid byte cursor and destination.
int get_pcm(uint32_t cursor, uint8_t *dst, uint32_t n) {
    acquire(pcm_mutex, WAIT_FOREVER);
    if (gate_byte == 0) {
        release(pcm_mutex);
        return 1;                   // No peek and no write to dst.
    }

    uint32_t w = read_write_cursor_under_same_mutex();
    uint32_t available = cursor > w ? 32000u - cursor + w : w - cursor;
    if (available < n) {
        release(pcm_mutex);
        return 0;
    }

    uint32_t tail = min(n, ring->capacity - cursor);
    copy_bytes(dst, ring->base + cursor, tail);
    if (tail < n)
        copy_bytes(dst + tail, ring->base, n - tail);

    release(pcm_mutex);
    return 1;                       // The peek did not consume ring data.
}

// Later in this caller, only after the compressor returned nonzero.
void advance_after_encode(LocalVoiceRecord *v, uint32_t input_pcm_bytes) {
    uint32_t next = v->cursor + input_pcm_bytes;
    acquire(cursor_mutex, WAIT_FOREVER);
    v->cursor = next % v->capacity;
    release(cursor_mutex);
}
```

See also: [Software gain from the callback to PCM](xip-playback-software-gain-route.md).

See also: [Local PCM ring: write, wrap and reset](upper-ram-voice-pcm-ring-append.md).

See also: [Local voice capture: admission and PCM cursor handling](xip-voice-pcm-capture-admission.md).

## Which numbers are used

- **Write cursor and availability.** The helper `0x0c13792c` reads the write cursor via `0x0c1b5900` → `0x0035e448`, which returns ring word +`0x04`. The real capture append from `0x0c1379e8` reaches the upper-RAM producer that updates the same word. The Thumb compare and conditional arithmetic at `0x0c137948..0x0c137954` compute the unsigned byte distance to that write cursor. The getter and this helper both call the acquire/release wrappers with the handle stored at `0x2010f184`; no lock timing was measured.
- **Copy at the boundary.** The getter passes `(ring, dst, n, cursor)` at `0x0c137b16` via `0x0c1b59a0` to upper-RAM entry `0x0035e5dc`. It reads ring capacity from +`0x08` and backing address from +`0x10`. When the request crosses the end, `0x0035e5fa` computes the tail length and `0x0035e632` the head length. The two byte-copy calls at `0x0035e60c` and `0x0035e616` fill the destination in that order. The ordinary copy path changes neither the ring's cursor words nor its fill count.
- **Task-local scratch and advance.** The task at `0x0c137b4c` clears all 1,920 bytes of its scratch destination before calling this getter: one word at `0x0c137b6c` and the remaining 1,916 bytes at `0x0c137b6e`. Thus the previously documented gate-zero result of 1 leaves **zeroed scratch** at this caller; it does not demonstrate copied PCM or prove anything reached a speaker. For a normal compressor call, `0x0c138e06` writes its sample count × 2 to the separate input-byte output. Only after a nonzero return at `0x0c137be8` does the task reach the unsigned remainder calculation at `0x0c137c18..0x0c137c20`. Its cursor is word +`0x08` of the record at `0x200cdafc`. The modulus is +`0x0c` of that record, not the encoder's output length. The initialized modulus is 32,000; the capture setup initializes the same ring capacity and explicitly clears the local cursor.

**Example, not a device measurement:** with a 32,000-byte ring, cursor 31,800 and write index 600, the getter sees 800 bytes available. A 640-byte peek copies 200 bytes at the tail followed by 440 from the beginning. It leaves the cursor at 31,800. If the task then accepts 640 input bytes, the later cursor update wraps it to 440.

## Exact data spans

| Unpacked file range | Checked data |
| --- | --- |
| `0x11fb38..0x11fb44` | Getter's three literal words: mutex-handle address, gate-byte address and PCM-ring address. |
| `0x19d90c..0x19d910` | Writer-index getter veneer: Thumb target `0x0035e449`. |
| `0x19d9ac..0x19d9b0` | Offset-copy veneer: Thumb target `0x0035e5dd`. |
| `0x243a88..0x243a90` | Initial record cursor and capacity words: `0xffffffff`, 32,000. The checked setup later clears the cursor before normal copying. |

Run `python3 -B analysis/verify_xip_local_pcm_worker.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_local_pcm_worker.py) validates the digest, arguments and gate branches, both veneer chains, the upper-RAM split-copy arithmetic and the task-side update. It does not execute the image, read out audio, or access the device.

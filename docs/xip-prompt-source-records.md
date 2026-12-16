# Main XIP: local prompt sources and playback rate

English | [Русский](xip-prompt-source-records.ru.md) · [Prompt dispatch](xip-label-dispatch.md) · [Embedded audio](prompt-assets.md)

In **1.1.0.90**, the decimal source path selects ten catalogue records that all have zero length. Three small gaps next to SBC runs instead hold the decoder-rate lookup and the prompt mutex name and attributes. These findings do not identify spoken content or establish audible playback.

See also: [Local prompt playback configuration](xip-prompt-playback-config.md).

## What the decimal path reads

When setup accepts sound `0x16` with the map selector zero, it installs the catalogue pointer at `0x0c1abc76` and stores the length of the local NUL-terminated source at `0x0c1abc86`. The conversion loop at `0x0c1abc92..0x0c1abc9e` subtracts ASCII `0x30` from each byte and stores its result in state starting at offset `+0x0c`. For an ordinary decimal digit, the result is a physical row number from 0 to 9, not a sound ID.

The audio callback `0x0c1aab68` reads that row number at `0x0c1aac30`, then gets its source pointer and byte count from eight-byte records at `0x0c1aac36..0x0c1aac3e`. Its feed path limits a chunk to the remaining bytes and the local queue allowance, keeps the byte cursor at state `+0x08`, and resets it and advances the row position at `+0x04` when the declared clip length is reached (`0x0c1aac08..0x0c1aac24`). The callback hands queued bytes to the local SBC wrapper at `0x0c1aac4e`.

Every decimal row has **length 0**. Rows 0, 1, 2, 4, 5, 6 and 9 point to the string `promptMutex`; rows 3, 7 and 8 point to the start of the next SBC run but do not select bytes from it. The [24 nonempty catalogue records](xip-label-dispatch.md#which-resolver-ids-have-asset-bytes) therefore do not establish playback for the decimal path.

## Three data records beside the SBC runs

| Unpacked file range, end exclusive | Record | Consumer |
| --- | --- | --- |
| `0x20bd48..0x20bd54` | Three little-endian 32-bit sample rates: 32,000, 44,100 and 48,000 Hz | Local stream setup indexes by `uint8(code − 1)` at `0x0c1abcee..0x0c1abd02`, with 16,000 Hz for indices above 2. |
| `0x20c564..0x20c570` | NUL-terminated string `promptMutex` | The name pointer occurs in the mutex descriptor, 15 zero-length catalogue rows and 15 checked fixed resolver branches. |
| `0x232a54..0x232a64` | Four words: name pointer `0x2c224564`, `0x0b`, 0, 0 | Setup at `0x0c1ac12e..0x0c1ac134` passes the record to the mutex creator and saves its result at `0x2013cbc0`. Request helper `0x0c1ab570` acquires and releases that same handle around its queue path. |

The stream-info helper at `0x0c1abcea` gets the decoder's local rate code. Only request ID `0x2e` retains the resulting rate on this setup path: the branch at `0x0c1abd14` selects RAM word `0x200ce1c8` for other IDs, initialized to 16,000 at file `0x24414c`. The chosen value is put in the configuration passed to local stream open at `0x0c1abd7c`. The lookup is not evidence that the embedded prompt assets include 44.1 or 48 kHz audio; the [standalone 32 kHz bank](prompt-assets.md#two-proven-data-references) is separately verified.

Run `python3 -B analysis/verify_xip_prompt_source_records.py unpacked.bin` with Capstone 5. The checker validates the stock image hash, nominal instructions and 40 documented data bytes. It neither runs the firmware nor outputs audio.

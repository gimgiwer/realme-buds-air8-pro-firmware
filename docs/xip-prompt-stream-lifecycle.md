# Local prompt stream: start, pre-stop fade and callbacks

English | [Русский](xip-prompt-stream-lifecycle.ru.md) · [Local playback configuration](xip-prompt-playback-config.md) · [Prompt gain processor](xip-prompt-playback-fade.md) · [Shared stream lifecycle](stream-lifecycle.md)

Stock **1.1.0.90** uses stream 3, direction 0, on the checked local prompt path. The path has separate saved request and start-marker bytes. On certain stop branches it sends a timing value of **7 or 50** and a zero target to an auxiliary gain handle before the ordinary stop and close calls. Neither value measures how long the firmware waits or what can be heard.

See also: [PCM fade completion: three qualifying passes](xip-aux-pcm-fade-completion.md).

## Local transition order

The function at `0x0c1abbd6` compares the previously saved byte at `0x2013c56c` with the requested state. If they match, `0x0c1abbe4` goes directly to the return, bypassing the following transition work. On a change, the routine saves the caller's separate byte to `0x2013c56d` and also to the previously documented startup-counter location. A zero requested state takes the stop branch.

After the [local open](xip-prompt-playback-config.md) at `0x0c1abd7c`, the checked direct-start branch optionally calls the local hook from `0x2013c588` with the saved normalized request from `0x2013c578`. It then sets the distinct start marker at `0x2013c5a8` to 1 and calls start at `0x0c1abda8`. A separate branch also reads that hook location and writes the marker at `0x0c1abfc4`; its preceding operation is outside this scope. On stop, `0x0c1abdd0` calls stop and `0x0c1abdd8` calls close, in that order. Both receive the same stream and direction. The caller does not branch on their returned statuses. The later write of `0x2f` at `0x0c1abdf0` goes to separate RAM word `0x200ce1c0`, not the saved callback argument.

## Optional fade before stop

One pre-stop branch tests the start marker and calls the fade wrapper with 7 at `0x0c1abf66`. Another tests `0x200ce1c0` for `0x15` and passes 50 at `0x0c1abf7a`. Both calls rejoin the ordinary stop path. This identifies the arguments and local tests, not the conditions needed for those branches on a particular device.

The wrapper at `0x0c1a4864` forwards stream 3, direction 0 and the timing argument to `0x0c1a413c`. When the stream record's bytes +`0x18`, +`0x1a` and +`0x28` are respectively nonzero, zero and nonzero, this routine resets +`0x24`, sets +`0x1a` to 1, and uses the auxiliary handle at +`0x20`. Its first setter at `0x0c0e0c98` stores the requested time in an allocated handle record at +`0x30`. Its second setter at `0x0c0e0c4c` requests zero gain at +`0x1c` of that same record. The following wait-helper call at `0x0c1a4196` takes mask `0x8000` and an argument of 300, separate from 7 or 50.

If the [existing PCM processor](xip-prompt-playback-fade.md) copies the time into its active field and starts its step calculation, the nominal finite formula is truncating `rate_arg * time / 1000 + 0.5` after the binary32 operations. At a synthetic rate argument of 16,000 this gives 112 or 800 steps. Those are conditional numerical examples, not evidence that the gain reached zero before close.

## The shared tail

On reaching `0x0c1abe08`, the routine first saves the requested state and then visits six records at `0x2013c528`, one 8-byte record per index. A nonzero byte at +0 is cleared **before** the optional call through the word at +4; the callback argument is the slot index, not the sound ID. Only a stop transition can then call the separate local hook from `0x2013c590` with `0x2013c578`'s word. In a host fixture with markers at 0, 2 and 5 but no installed callback in slot 2, the loop clears all three markers and calls only slots 0 and 5.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0c8cc0,0x0c8cc4)` | Auxiliary time setter's gain-record bank pointer. |
| `[0x18c1a0,0x18c1a8)` | Stream-record bank pointer and binary32 zero target. |
| `[0x193e78,0x193e80)`, `[0x193ea0,0x193ea4)` | Saved state and transition byte pointers; separate stop-state word pointer. |
| `[0x193ecc,0x193ee0)` | Five directly used local start, tail and notification pointers. |
| `[0x194028,0x194030)`, `[0x194034,0x194038)` | Repeated state and hook pointers read on separate branches. |

The [checker](../analysis/verify_xip_prompt_stream_lifecycle.py) pins the stock image and checks the local arms, all 56 newly typed literal bytes and the host fixtures. No walker roots are added. It does not execute the firmware or check physical playback.

```sh
python3 -B analysis/verify_xip_prompt_stream_lifecycle.py unpacked.bin
```

# CP0 graph: layer execution, retained samples and the run marker

English | [Русский](cp0-layer-run-state.ru.md) · [Registered callbacks](cp0-code.md#four-enn-operator-constructors-and-their-run-callbacks) · [Activation return values](cp0-activation-dispatch.md)

In stock 1.1.0.90 the two calls to layer +`0x44` are alternatives. One follows an overlap-safe history move, the other does not. A layer can also be skipped. This is the outer execution loop, distinct from a CONV1 callback's own optional activation at +`0x40`. It does not show which layers run in a listening session.

## Two counters, one marker per layer

The call at `0x00205a6c` reaches wrapper `0x002082e4`. With bit 0 of wrapper +4 clear, the wrapper returns zero without entering the graph. With the bit set it increments wrapper +8, then passes **G = wrapper +`0x10`** to `0x00208754`. The branch for graph states 0 and 1 stores 2 at G+4. On the ordinary path that reaches the layer loop, G+`0x2c` gives the count and G+`0x48` the base of live **72-byte** records.

At `0x00208894..0x002088a8`, a record **L** is skipped only when its halfword at +`0x10` equals 1 **and** the word at +8 is nonzero. Otherwise the loop writes 1 at L+8 **before** the move or callback. This is a visit marker, not a certificate of a successful run. A separate clear helper at `0x00208964` traverses 24-byte descriptors. In the matched-input branch it uses the corresponding 72-byte live-record stride and clears L+8 at `0x002089d8`. The clear is not shown to run before every graph invocation.

## Move or call directly

For a nonempty list at L+`0x18`, the worker uses the last 20-byte record R, selected by the halfword count at L+`0x12`. Let H be the word at R+8. For H = 0 the code calls the method directly at `0x00208882`. Otherwise it follows the pointer at R+0 to T. On the ordinary history path it reads the base B at T+4, count N at T+8 and byte width W from the high byte of the halfword at T+`0x0c`. The arguments at `0x002088ce` implement:

```text
move(B, B + (N - H) * W, H * W)
status = method(L)
```

The [overlap-safe move](ram1-voice-work-and-overlap-copy.md#why-the-history-shift-is-overlap-safe) goes through `0x002b3018`. For example, N = 8, H = 5 and W = 2 copy ten bytes from B+6 to B; these ranges overlap. The method is called at `0x002088d6` after that move. Both sites pass L as the only explicitly prepared argument and use the same +`0x44` slot.

If a method returns nonzero, the local branch at `0x002088dc` stores that value at G+4 and returns without incrementing G+8. After normal traversal, including an empty layer list, the worker stores and returns **1** and increments **G+8** at `0x0020876a`. That counter is not the wrapper counter. Neither one is a count of individual callback calls. The earlier branch for a previous G+4 above 1 also increments G+8: after a diagnostic it reloads the previous state at `0x00208768` and joins the same counter update without traversing layers. G+8 is therefore not a count of successful traversals.

## Checked file spans

The 13 names at `[0x207174,0x207260)` occupy **236 bytes**, including internal alignment and the last terminator. Fourteen separate words point to those names: the registry label has two checked literal slots. Two more words point to the state and marker messages at `[0x1a1ee8,0x1a1f01)` and `[0x1a1f28,0x1a1f47)`. Together these are **356 bytes**: 236 name bytes, 64 pointer bytes and 56 message bytes. Names identify diagnostic arguments, not additional entry points.

Run `python3 -B analysis/verify_cp0_layer_run_state.py unpacked.bin`. The [checker](../analysis/verify_cp0_layer_run_state.py) checks the pinned image and Capstone 5 instructions. It does not execute the firmware or load a model.

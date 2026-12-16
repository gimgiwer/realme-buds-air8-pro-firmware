# CHUNK: splitting rows of signed-16 data

English | [Русский](xip-chunk-operator.ru.md) · [Built-in operator lists](init-audio-state.md#the-18-entry-list-and-the-four-entry-list)

The compiled CHUNK operator splits consecutive columns of a signed-16 buffer into separate outputs. It keeps row order and can shift samples when an output uses a different binary-point setting. The separate four-entry CP registration does **not** contain CHUNK. This describes the compiled operator, not which operators a shipped voice path uses.

## Descriptor and constructor

The 12-byte descriptor at unpacked offset `0x207288` contains ID `0x0102`, a Thumb constructor pointer `0x0c109649` at file `0x20728c`, and the name pointer `0x2c1ba39c`. The table pointer at file `0x242de0` is entry 12 (zero-based) of the 18-entry register-all list. The four-entry list at `0x24252c` contains CONV1, RESHAPE, GRU and VMUL.

The constructor starts at `0x0c109648`. Its load at `0x0c10964c` reads the word `0x0c109511` at file `0x0f1688`; the next instruction installs this run pointer in the operator at +0x44. It checks the format halfword +0x0c of the descriptor associated with the **first** view and that of the **last** view for `0x0200` (the diagnostics call it int16). It does not loop over the intermediate views. It returns 0 when both checks pass, or `0x80000008` when either check fails. The two format messages are at file `0x1a2344` and `0x1a2370`.

The run body occupies `[0x0c109510, 0x0c109646)` and makes no calls; the constructor body is `[0x0c109648, 0x0c109686)`. The mismatch calls at `0x0c109676` and `0x0c109680` use the diagnostic veneer `0x0c1b54b0` to `0x002b2a70`, whose ordinary path returns at `0x002b2aa2`. Both mismatch branches join the return at `0x0c10967a`. Neither is a terminal diagnostic call.

## View records and split order

The operator's +0x18 field points to a table with a **20-byte stride**. Each view starts with a pointer to a buffer descriptor and carries two word offsets at +0x04 and +0x08. The code computes the starting address as descriptor buffer pointer (+0x04) plus the sum of the two view offsets times the high byte of descriptor format +0x0c. For `0x0200` the multiplier is two bytes per element. Descriptor +0x10 is the **signed halfword** used for the shift difference.

For an ordinary row split with 1 ≤ K ≤ C, the three unsigned halfwords behind the operator's +0x20 pointer are **K** outputs, **H** rows and **C** source columns per row, in that order. The input is view 0. Output j uses view `view_count - K + j` with the count read as a halfword at operator +0x12. The input index advances by C elements between rows; each output row is packed with its own width and does not inherit the input stride.

At `0x0c109542..0x0c109554`, the code forms q = ceil(C/K), then r = C − (q−1)K. The first r outputs take q columns; the rest take q−1, with each width floored at one. If C is divisible by K, r = K and every output has width q. This is not a split that puts one whole remainder in the final output. Starting at source column zero, a single cursor advances by each output width. The row loop at `0x0c1095bc` or `0x0c109612` repeats that same column selection for H rows. A zero row count skips the sample loops.

## Sample shifts and example

Define delta = output descriptor shift − input descriptor shift. The loop uses an arithmetic right shift when delta is positive; otherwise it left-shifts by −delta, including the identity case. It always stores the low 16 bits. There is no rounding step or saturating store; the left-shift path can discard high bits. This is not a floating-point conversion.

```c
int q = (C + K - 1) / K;
int r = C - (q - 1) * K;
int cursor = 0;
for (int j = 0; j < K; ++j) {
    int width = max(1, j < r ? q : q - 1);
    int delta = shift_out[j] - shift_in;
    for (int row = 0; row < H; ++row) {
        for (int k = 0; k < width; ++k) {
            int32_t x = read_s16(input, row*C + cursor + k);
            uint32_t y = delta > 0 ? asr32(x, delta) : lsl32(x, -delta);
            write_low_halfword(output[j], row*width + k, y);
        }
    }
    cursor += width;
}
```

With two rows `[0,1,2,3,4]` and `[5,6,7,8,9]`, K = 3 and equal shift settings, the widths are 2, 2 and 1. The three packed outputs are `[0,1,5,6]`, `[2,3,7,8]` and `[4,9]`. With a positive delta of 2, an input of −9 becomes −3; with a delta of −2, 16,384 shifts to a word whose low halfword is zero.

## Data spans

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x0f1688, 0x0f1698)` | Run pointer, two diagnostic pointers, and status word. |
| `[0x1a2344, 0x1a236f)` | Input format diagnostic with NUL. |
| `[0x1a2370, 0x1a239c)` | Output format diagnostic with NUL. |
| `[0x1a239c, 0x1a23a2)` | `CHUNK` with NUL. |
| `[0x207288, 0x207294)` | Compiled operator descriptor. |

The five ranges add **121 typed bytes** without counting the existing list entry again. Run `python3 -B analysis/verify_xip_chunk_operator.py unpacked.bin` with Capstone 5. The checker reads the pinned image and checks synthetic layouts without executing firmware.

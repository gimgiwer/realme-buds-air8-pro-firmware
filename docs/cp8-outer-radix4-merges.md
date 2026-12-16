# CP8: outer four-way merges at lengths 120 and 480

English | [Русский](cp8-outer-radix4-merges.ru.md) · [Two-way merge](cp8-radix2-combination.md) · [240-pair case](cp8-radix4-final-combination.md)

Stock 1.1.0.90 CP8 combines **four 30-pair groups** at length 120. At length 480 it performs that same operation four times on disjoint blocks, then combines the resulting four 120-pair groups. The code has three different instruction sequences, but they produce the same expressions after accounting for the spacing of the input pairs and the rotation indices.

See also: [LHDC v5: complete checks for all three transform sizes](cp8-joined-transforms.md).

## Group sizes and addressing

Let R denote the length in complex pairs. Each four-way merge covers 4L pairs. For positions k from 0 to L−1 it replaces local slots k, k+L, k+2L and k+3L, using rotations numbered sk, 2sk and 3sk in the R-pair table. In all three rows s = R/(4L).

| R | L | s | Blocks | Setup | Loop body | Nonzero flag |
| ---: | ---: | ---: | ---: | --- | --- | --- |
| 120 | 30 | 1 | 1 | `0x00202e9c` | `0x00202f02..0x00203082` | `0x00202ed0` |
| 480 | 30 | 4 | 4 | `0x00203974` | `0x002039da..0x00203b5c` | `0x002039a8` |
| 480 | 120 | 1 | 1 | `0x00203b5e` | `0x00203bbe..0x00203d40` | `0x00203b8c` |

The saved work pointer starts 80 bytes before the buffer and advances by 40 between five-pair gathers. At the end of 24 gathers, it is 840 bytes beyond the start. Subtracting `0x340` gives a cursor eight bytes beyond the first pair and subtracting `0x250` gives the stop, 240 bytes further. Each iteration reads its first pair at cursor−8 and advances by eight. The 480-pair path increments its next counter and clears the previous one at `0x00203d42..0x00203d4c`. After 96 gathers the saved offset is 3720. The final subtractions, `0xe80` and `0xac0`, give cursor 8 and stop 968, exactly 120 iterations.

For the rotation table T in state +`0x108`, put h = 8s bytes. The two advancing pointers start at T+h and T+3h and read one step behind. The second rotation uses twice the first pointer plus a saved offset −T−2h for the real component and −T−2h+4 for the imaginary one. This produces the three indices in the table without assuming that neighboring pairs always use neighboring coefficients.

## What the outputs contain

The common calculation uses signed arithmetic shifts by two on both components before rotation. Each complex product adds 2³⁰ **once** to each combined 64-bit component before extracting bits 31–62. All pair additions and subtractions retain the low 32 bits of each component.

```text
a = ASR2(X[k])
b = cmul_round(ASR2(X[k+L]),  T[s*k])
c = cmul_round(ASR2(X[k+2L]), T[2*s*k])
d = cmul_round(ASR2(X[k+3L]), T[3*s*k])
p = a+c; q = a-c; u = b+d; v = b-d
Y0 = p+u; Y2 = p-u
Y1 = (q.re+v.im, q.im-v.re)
Y3 = (q.re-v.im, q.im+v.re)
if state_flag != 0: swap(Y1,Y3)
```

All three blocks store Y0 and Y2 before testing state +4. The alternative branches write the same odd pair positions with the results exchanged. For example, with synthetic input pair i equal to ((i²+6) mod 79−52, (5i+10) mod 29−18), the two L = 30 cases independently give (−18, −2) at index 0 and (6, 3) at index 29 of the first block. The L = 120 case on the same initial input, not on the result of the preceding merge, gives (−30, −9) and (−6, 9) at indices 0 and 119.

Run `python3 -B analysis/verify_cp8_outer_radix4_merges.py unpacked.bin`. The [checker](../analysis/verify_cp8_outer_radix4_merges.py) follows register dependencies and temporary stack slots in the three arithmetic blocks. It compares all eight final component expressions under each sign choice, including the pairing of the low and high words and the rounding carry. It also checks the position census and examples using [reconstructed rotations](cp8-r240-twiddle-replay.md). It neither executes the firmware nor establishes the whole transforms, a sample rate or a codec mode.

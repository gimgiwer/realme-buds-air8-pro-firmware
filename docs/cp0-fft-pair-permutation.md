# CP0 Real FFT: Bit Reversal of Whole Word Pairs

English | [Русский](cp0-fft-pair-permutation.ru.md) · [Real FFT constructor](cp0-audio-transform.md) · [Real-bin folding](cp0-real-fft-mirror-fold.md)

Stock **1.1.0.90**. In the linked real FFT, `0x0020313c` does an in-place **bit reversal of complete pairs of 32-bit words**. It is called both on the first generated coefficient row and on the complex scratch pairs. It is not a reversal of byte order, a sign flip, or a permutation of the individual words inside each pair.

See also: [CP0 FFT: first complex radix-4 stage](cp0-fft-first-radix4-stage.md).

## Three witnessed call arguments

| Caller | n in words | Pairs moved or retained |
| --- | ---: | ---: |
| First coefficient builder, tail call `0x00203b9c` | 64 or 128 | 32 or 64 |
| Forward core before complex work, `0x00203c58` | 256 or 512 | 128 or 256 |
| Inverse core after real-bin unfolding, `0x00203e74` | 256 or 512 | 128 or 256 |

The coefficient builder sets r1 to metadata +`0x08` at `0x00203b92`, and the transform core loads two metadata words with a post-increment at `0x00203c30..0x00203c32`, leaving that same offset for both core calls. That pointer is the start of temporary integer offsets **O**, not scratch samples. The two metadata words used for the row lengths are not overwritten. The second coefficient row is not passed to this tail call.

## Two swap schedules, same index rule

The setup at `0x00203146..0x0020319e` starts with O[0]=0, halves the working length at each step, and appends the preceding offset prefix plus that halved length. Although the addition at `0x0020317c` uses binary32 after signed integer conversion, every offset for the four admitted arguments is a small exactly represented integer. The final comparison at `0x00203194` tests 8m against l, where m is the **new** doubled count after the last append. It chooses the four-swap branch on equality; otherwise it takes the two-swap branch. Here the arguments of swap_pair are **word** indices: each swap exchanges words at i and i+1 with words at j and j+1.

```text
O[0] = 0
l = n
m = 1
while 8*m < l:
    l = l / 2
    for j in 0 .. m-1:
        O[m+j] = O[j] + l
    m = 2*m
s = 2*m

if 8*m == l:
    for k in 0 .. m-1:
        for j in 0 .. k-1:
            a = 2*j + O[k]
            b = 2*k + O[j]
            swap_pair(a,     b)
            swap_pair(a+s,   b+2*s)
            swap_pair(a+2*s, b+s)
            swap_pair(a+3*s, b+3*s)
        a = 2*k + O[k] + s
        swap_pair(a, a+s)
else:
    for k in 1 .. m-1:
        for j in 0 .. k-1:
            a = 2*j + O[k]
            b = 2*k + O[j]
            swap_pair(a,   b)
            swap_pair(a+s, b+s)
```

The two-swap branch is `0x002031ac..0x00203232`. The four-swap branch first handles k=0 at `0x00203240..0x00203278`, then performs the off-diagonal exchanges at `0x002032b4..0x00203366` and each later diagonal exchange at `0x00203368..0x002033aa`. It swaps raw loaded words without changing their order inside each pair or performing float arithmetic on the values.

| n in words | Final m | Final l | Temporary O word count | Swap schedule | Pair swaps |
| ---: | ---: | ---: | ---: | --- | ---: |
| 64 | 4 | 16 | 4 | Two | 12 |
| 128 | 4 | 32 | 4 | Four and diagonal | 28 |
| 256 | 8 | 32 | 8 | Two | 56 |
| 512 | 8 | 64 | 8 | Four and diagonal | 120 |

## Offline permutation check

For each of those four sizes, a host replay of the witnessed swaps independently matches **rev(log₂(n/2), k)** for every destination pair k. Here rev reverses exactly that many bits of the pair label and does not change the pair contents. Every moved pair participates in just one swap; applying the permutation twice restores both words in all positions. For n=256 the first eight destination pair labels are **[0,64,32,96,16,80,48,112]**. For n=512 they are **[0,128,64,192,32,160,96,224]**. The checks use synthetic pair labels, not actual signal or table contents.

No new data annotations or entry points. Run the [read-only static verifier](../analysis/verify_cp0_fft_pair_permutation.py):

```sh
python3 analysis/verify_cp0_fft_pair_permutation.py unpacked.bin
```

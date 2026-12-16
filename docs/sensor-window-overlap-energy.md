# Sensor windows: squared overlap by hop phase

[Русская версия](sensor-window-overlap-energy.ru.md)

The 11 documented selector cases in stock 1.1.0.90 reuse seven signed Q15 half-windows. Folding the stored squared weights by hop phase gives a near-unity sum, but not exactly one at every phase. This is a calculation on the shipped coefficients. It does not show that the event path performs synthesis or overlap-add.

## Exact stored coefficients, ideal scale

The [selector](sensor5-data.md) at `0x004d1d2c` returns the half-window and an exponent flag. The [event constructor](sensor-event-window-power.md) calls it at `0x004c8916`, converts Q15 using 2⁻¹⁵ and multiplies by `1/sqrt(1 << flag)` at `0x004c8926..0x004c8940`. It reads stored positions 0 through N/2, then mirrors the others at `0x004c8948..0x004c8956`. The table below applies that normalization convention to each supported `(N,H)` pair; it does not assert that every pair runs.

For a sample at phase r of an analysis grid with starts spaced by H, the windows covering it supply indices `r, r+H, r+2H, …` less than N. Square those coefficients and add them. The numerator is exact integer arithmetic on the stored words. The denominator uses the **ideal** scale, particularly for flag 1 where an actual binary32 implementation rounds `1/sqrt(2)`.

```text
Q[i] = half[min(i, N-i)]
S[r] = sum(Q[i]^2 for i = r, r+H, ... while i < N)
E[r] = S[r] / (2^30 · 2^flag),  0 ≤ r < H
error_ppm[r] = 10^6 · (E[r] - 1)
```

This is a sum of squares. It is not the sum of window amplitudes, the RMS of a single frame, a measured level or a proposed synthesis rule.

| N | Hop H | Flag | Min numerator | Max numerator | Min to max error, ppm of unity |
|---:|---:|---:|---:|---:|---:|
| 128 | 60 | 0 | 1,073,641,936 | 1,073,706,068 | −93.028 to −33.300 |
| 128 | 64 | 0 | 1,073,647,648 | 1,073,707,648 | −87.708 to −31.829 |
| 256 | 60 | 1 | 2,147,374,089 | 2,147,534,594 | −51.017 to +23.724 |
| 256 | 64 | 1 | 2,147,281,411 | 2,147,391,860 | −94.174 to −42.742 |
| **256** | **120** | **0** | **1,073,676,289** | **1,073,774,057** | **−61.034 to +30.019** |
| 256 | 128 | 0 | 1,073,605,122 | 1,073,711,236 | −127.314 to −28.487 |
| 256 | 160 | 0 | 1,073,637,058 | 1,073,708,521 | −97.571 to −31.016 |
| 512 | 120 | 1 | 2,147,374,089 | 2,147,534,594 | −51.017 to +23.724 |
| 512 | 128 | 1 | 2,147,207,950 | 2,147,327,543 | −128.382 to −72.692 |
| 512 | 240 | 0 | 1,073,676,289 | 1,073,776,145 | −61.034 to +31.964 |
| 512 | 256 | 0 | 1,073,596,905 | 1,073,676,289 | −134.966 to −61.034 |

## The observed event window: 256 samples, hop 120

The bold row is the window selected by the traced event constructor. The following subset shows the changing envelope from a flat central contribution to two overlapping weights. The values in the middle column are the actual mirrored half-window words, not generated sine approximations.

| Phase r | Contributing positions | Stored words Q in that order | Sum of integer squares S | Error, ppm |
|---:|---|---|---:|---:|
| 0 | 0, 120, 240 | 0, 32767, 0 | 1,073,676,289 | −61.034 |
| 16 | 16, 136 | 0, 32767 | 1,073,676,289 | −61.034 |
| 17 | 17, 137 | 495, 32764 | 1,073,724,721 | −15.928 |
| 39 | 39, 159 | 11156, 30811 | 1,073,774,057 | +30.019 |
| 68 | 68, 188 | 23170, 23170 | 1,073,697,800 | −41.001 |
| 119 | 119, 239 | 32764, 495 | 1,073,724,721 | −15.928 |

The peak occurs first at phase 39. At phase 0 the only nonzero contribution is 32767, not 32768, so even that plateau gives less than one under the actual Q15 convention. Summing all 120 phase numerators gives **128,847,870,171**. Dividing by `256 × 2^30` gives the ideal mean square of one window, about **0.4687458210**, whose square root is **0.6846501450**. The earlier [grouped binary32 replay](sensor-event-window-power.md) obtains **0.6846501231** for the event RMS; it rounds products, fused accumulations and the final square root in the observed order. These are different calculations on the same weights.

## Why the half-hop cases use flag 1

The four flag-1 cases reuse the exact half-window returned at twice their hop with flag 0. For a smaller hop H, split the contributing indices into alternating entries. They are the two phase classes r and r+H at hop 2H. The squared scale from flag 1 divides their sum by two, hence its exact ideal energy at phase r is the average of those two long-hop energies.

```text
E_H,flag1[r] = (E_2H,flag0[r] + E_2H,flag0[r+H]) / 2
```

This identity holds for all the stored coefficients because the table pointers match; it does not require guessing how a window was generated. The [offline checker](../analysis/verify_sensor_window_overlap_energy.py) verifies the return cases, exact integer extrema, event subset and four phase identities against the pinned image without running the firmware. No new byte spans or code roots are claimed.

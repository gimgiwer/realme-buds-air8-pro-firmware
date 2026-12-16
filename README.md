# realme Buds Air 8 Pro firmware

[English](#english) | [Русский](#русский)

## English

OTA image for firmware `1.1.0.90`, reported by the repository author as captured from Realme Link (`com.realme.link`) on Android during an update. The analysis below is specific to this image.

## Documentation

- [Firmware map](docs/firmware-map.md): every on-disk region, sensor load directory, and measured static-analysis coverage.
- [Firmware analysis](docs/firmware-analysis.md): boot, RTOS, audio, Bluetooth and peripherals.
- [Sensor-hub DSP entry points](docs/sensor-dsp.md): recovered FIR-LMS, event and wind processing routines.
- [CP audio dispatch](docs/cp-audio.md) and [RTOS thread creation](docs/rtos-threads.md).
- [Sensor event and wind pipeline](docs/sensor-wind-event.md) and [peripheral state machines](docs/peripherals.md).
- [Equalizer coefficient preparation](docs/eq-coefficients.md): parameter records, band bounds, and generated coefficient blocks.
- [Adaptive FIR updates](docs/sensor-fir.md), [capacitive wear and gestures](docs/capsensor.md), and [key dispatch](docs/key-dispatch.md).
- [Hearing and ear scan](docs/hearing-and-ear-scan.md), [multipoint audio focus](docs/multipoint.md), and [A2DP buffering](docs/a2dp-latency-factor.md).
- [Gesture settings](docs/gesture-settings.md) and [audio gain and DRC](docs/audio-gain.md).
- [Battery reporting](docs/battery-reporting.md), [call audio](docs/call-audio.md), [call gestures](docs/call-gestures.md) and [sensor DSP callbacks](docs/sensor-callbacks.md).
- [Embedded prompt audio](docs/prompt-assets.md): SBC banks and the verified resource catalogue.
- [Read-only map generator](analysis/map_firmware.py): reproduces the region inventory and optional Thumb census.
- [Sensor DSP frames and results](docs/sensor-frame-processing.md).
- [Battery warning sounds](docs/power-prompts.md).
- [Playback clock correction](docs/playback-clock.md).
- [Spatial PCM processing](docs/spatial-audio.md).
- [A2DP stream lifecycle](docs/stream-lifecycle.md).
- [Board power states](docs/board-power.md).
- [Sensor echo cancellation](docs/sensor-aec.md).
- [Runtime event dispatch](docs/runtime-dispatch.md).
- [Voice prompt queue](docs/prompt-queue.md).
- [Decoder PCM handoff](docs/codec-pcm.md).
- [Byte evidence index](docs/byte-evidence.md): query any OTA or unpacked offset and see the evidence status. [Per-region snapshot](docs/coverage-report.md) ranks the largest gaps.
- [Resident CP audio dispatch](docs/cp-resident-audio.md).
- [Wear and media controls](docs/wear-behavior.md).
- [EQ coefficient installation](docs/eq-installation.md).
- [Quiet PCM consumers](docs/quiet-routing.md).
- [Voice capture and encoding](docs/voice-audio.md).
- [Sensor results reaching the MCU](docs/sensor-results.md).
- [Codec data tables](docs/codec-data-map.md).
- [Sensor transform tables](docs/sensor-tables.md).
- [MCU initialized data](docs/init-data-map.md).
- [CP model data boundaries](docs/cp-model-map.md).
- [Main RAM2 code and tables](docs/ram2-map.md).
- [Main XIP data tables](docs/xip-tables.md).
- [Codec clock and gain tables](docs/xip-layout.md).
- [ANC and audio startup data](docs/init-peripherals.md).
- [Main XIP dispatch evidence](docs/xip-mixed.md).
- [CP slot 0 module code](docs/cp0-code.md).
- [Sensor library dispatch](docs/sensor0-code.md).
- [Opus tables after the sensor image](docs/xip-post-sensor.md).
- [Additional XIP audio records](docs/xip-label-neighbors.md).
- [Sensor segment 2 data](docs/sensor2-data.md).
- [Peripheral dispatch in XIP](docs/xip-peripheral-dispatch.md).
- [Peripheral data in XIP](docs/xip-peripheral-data.md).
- [Audio data near the end of XIP](docs/xip-audio-tail.md).
- [CP slot 0 library boundaries](docs/cp0-tail.md).
- [Upper RAM audio helpers](docs/upper-ram-audio.md).
- [RAM2 library helpers](docs/ram2-utilities.md).
- [RAM1 nominal utility entries](docs/ram1-utilities.md).
- [XIP audio labels and callers](docs/xip-label-dispatch.md).
- [XIP peripheral literals](docs/xip-peripheral-literals.md).
- [Sensor runtime callbacks](docs/sensor0-runtime.md).
- [LLAC synthesis window data](docs/cp6-coefficients.md).
- [RAM1 voice and timing routines](docs/ram1-audio.md).
- [XIP calibration and audio records](docs/xip-label-middle.md).
- [LHDC v5 nominal DSP data](docs/cp8-data-map.md).
- [Initialized audio registry data](docs/init-audio-state.md).
- [Sensor DSP dispatch tables](docs/sensor4-modes.md).
- [Earlier Main XIP audio labels](docs/xip-label-earlier.md).
- [LLAC DSP code boundaries](docs/cp6-dsp-code.md).
- [Sensor segment 5 data](docs/sensor5-data.md).
- [Peripheral initializer records](docs/init-peripheral-tail.md).
- [LHDC v5 nominal DSP kernels](docs/cp8-dsp-code.md).
- [RAM2 tail utility routines](docs/ram2-tail.md).
- [Small sensor-hub records](docs/sensor-small-records.md).
- [Resident codec-overlay audio utilities](docs/cp0-audio-utilities.md).
- [XIP timer and audio labels](docs/xip-timer-audio-labels.md).
- [XIP codec HAL audio labels](docs/xip-codec-hal-labels.md).
- [RAM2 terminal audio structures](docs/ram2-final-audio.md).
- [SBC and AAC overlay data](docs/sbc-aac-data.md).
- [Resident CP audio literals and initialization](docs/cp-resident-data.md).
- [XIP media worker labels](docs/xip-media-worker-labels.md).
- [LLAC numeric table consumers](docs/cp6-numeric-tables.md).
- [Sensor hub DSP tables and consumers](docs/sensor2-dsp-tables.md).
- [Audio and peripheral initialization records](docs/init-audio-peripheral-state.md).
- [RAM1 voice DSP helpers](docs/ram1-voice-dsp.md).
- [LHDC v5 fixed-point data and operations](docs/cp8-fixed-point-detail.md).
- [Local UI and audio initializers](docs/init-ui-audio-defaults.md).
- [XIP local ANC and audio worker labels](docs/xip-anc-worker-labels.md).
- [Sensor hub numeric helpers](docs/sensor0-numeric-math.md).
- [SBC and AAC nominal audio helpers](docs/sbc-aac-kernels.md).
- [Local XIP audio state and callbacks](docs/xip-audio-state-islands.md).
- [CP0 voice DSP math](docs/cp0-voice-nominal-math.md).
- [LLAC synthesis state and scalars](docs/cp6-synthesis-state.md).
- [Initial sound and UI state](docs/init-sound-state.md).
- [Sensor hub ANC constants](docs/sensor4-anc-constants.md).
- [Upper-RAM voice processing helpers](docs/upper-ram-voice-init.md).
- [XIP codec worker labels](docs/xip-codec-worker-labels.md).
- [LHDC v5 local output conversion](docs/cp8-local-audio-math.md).
- [Capsensor state initializers](docs/capsensor-state-init.md).
- [CP0 local PCM reconstruction](docs/cp0-local-audio-math.md).
- [Sensor PCM decimator arithmetic](docs/sensor-decimator-math.md).
- [XIP voice DSP and audio labels](docs/xip-voice-dsp-labels.md).
- [Local XIP audio arithmetic](docs/xip-local-audio-math.md).
- [CP0 voice filter literals](docs/cp0-voice-filter-literals.md).
- [Media startup labels](docs/xip-media-init-labels.md).
- [Sensor filter parameter bounds](docs/sensor-filter-parameter-bounds.md).
- [LLAC post-transform arithmetic](docs/cp6-post-transform-math.md).
- [Voice prompt source records](docs/xip-prompt-source-records.md).
- [Local audio control initializers](docs/init-local-audio-controls.md).
- [CP0 voice spectral kernels](docs/cp0-voice-bin-kernels.md).
- [LLAC spectral scaling routines](docs/cp6-spectral-scale-reconstruction.md).
- [Local playback timing callbacks](docs/xip-playback-clock-logic.md).
- [Sensor FIR quantization and state](docs/sensor-fir-quantization.md).
- [RAM2 local resampling arithmetic](docs/ram2-resample-recurrence.md).
- [Capsensor baseline and state tracking](docs/capsensor-baseline-math.md).
- [CP0 complex audio post-filter](docs/cp0-complex-audio-gain.md).
- [LHDC v5 overlap reconstruction](docs/cp8-overlap-reconstruction.md).
- [Main voice PCM adapter](docs/main-voice-pcm-adapter.md).
- [Peripheral sample and state transitions](docs/peripheral-sampling-state.md).
- [Sensor FIR signal staging](docs/sensor-fir-signal-path.md).
- [Local PCM ring reader](docs/xip-local-pcm-worker.md).
- [LLAC local sample staging](docs/cp6-local-sample-staging.md).
- [CP0 local voice statistics](docs/cp0-voice-statistic-update.md).
- [Main MCU call PCM output](docs/main-call-pcm-output.md).
- [Local battery level state](docs/battery-level-state.md).
- [Local prompt playback configuration](docs/xip-prompt-playback-config.md).
- [Sensor spectral state update](docs/sensor-spectral-state-update.md).
- [LHDC v5 alternate local overlap path](docs/cp8-synthesis-overlap-alternative.md).
- [CP0 local voice analysis arithmetic](docs/cp0-voice-analysis-arithmetic.md).
- [Sensor spectral convergence metric](docs/sensor-spectral-metric-readout.md).
- [Local call PCM gain processing](docs/main-call-gain-processing.md).
- [Local prompt sample worker](docs/xip-prompt-sample-worker.md).
- [Local case or wear state transition](docs/case-and-wear-transition.md).
- [CP0 spectral means and residual restore](docs/cp0-local-spectral-reduction.md).
- [AAC local PCM staging](docs/aac-pcm-local-staging.md).
- [Sensor wind metric smoothing](docs/sensor-wind-metric-smoothing.md).
- [Call playback readiness and PCM staging](docs/main-call-playback-readiness.md).
- [Capsensor calibration arithmetic](docs/capsensor-calibration-arithmetic.md).
- [Local prompt gain targets](docs/xip-prompt-playback-fade.md).
- [Stereo mixing and lane scales](docs/xip-spatial-lane-transition.md).
- [ANC-assist FIR banks and rate selectors](docs/xip-dsp-coefficient-banks.md).
- [Noise, wind and howling status tables](docs/sensor-event-state-labels.md).
- [MCU noise and wind callbacks](docs/main-anc-event-consumers.md).
- [Voice DSP buffer reset](docs/xip-voice-buffer-reset.md).
- [PCM gain curves and timing](docs/xip-pcm-gain-curves.md).
- [Capsensor calibration code adjustment](docs/xip-capsensor-adjustment.md).
- [Noise thresholds and transition counters](docs/sensor-noise-transitions.md).
- [Leakage detection by power ratio](docs/sensor-leak-power-ratio.md).
- [ANC-assist FIR processing and history](docs/xip-assist-fir-processing.md).
- [Stereo fade and high-rate sample expansion](docs/xip-spatial-transition-control.md).

## File metadata

- Filename: `realme Buds Air8 Pro&643&1.1.0.90.bin`
- Version: `1.1.0.90`
- Compressed size: `1454206` bytes
- Unpacked size: `2377308` bytes (19 LZMA chunks)
- MD5: `0391f6cc6d41cc6d1f21a5c75cca9e7a`
- Unpacked SHA-256: `c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd`
- OTA SHA-256: `9baddb14dbb6ac945d0191bf41d907a1610528c2357f7919884ed68898a6b61f`
- Trailer at offset `0x163050`:
  - `CRC32_OF_IMAGE=0x4E9CC64B`
  - `PRODUCT_ID=0x066C12`

## Container format

The image is not encrypted. It starts with `0xFFFFFFFF`, followed by 19 raw `FORMAT_ALONE` LZMA chunks prefixed with a 4-byte big-endian compressed length (`128 KiB` per full chunk), and ends with the ASCII trailer at `0x163050`.

```python
import hashlib, lzma, struct, zlib
from pathlib import Path

data = Path("realme Buds Air8 Pro&643&1.1.0.90.bin").read_bytes()
assert data[:4] == b"\xff" * 4
end = data.rindex(b"CRC32_OF_IMAGE=")
assert end == 0x163050
assert zlib.crc32(data[:end + len(b"CRC32_OF_IMAGE=0x")]) == 0x4E9CC64B

pos, chunks = 4, []
while pos < end:
    assert pos + 4 <= end
    size = struct.unpack_from(">I", data, pos)[0]
    pos += 4
    assert 13 <= size <= end - pos
    dec = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    chunk = dec.decompress(data[pos:pos + size], max_length=131073)
    assert dec.eof and not dec.unused_data and len(chunk) <= 131072
    chunks.append(chunk)
    pos += size

assert [len(chunk) for chunk in chunks] == [131072] * 18 + [18012]
unpacked = b"".join(chunks)
assert hashlib.sha256(unpacked).hexdigest() == (
    "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
)
Path("unpacked.bin").write_bytes(unpacked)
```

### Reproduce the static checks

After unpacking, use Python 3 and Capstone 5 to run the checkers and regenerate the Thumb coverage census:

```sh
(
    set -e
    for check in analysis/verify_*.py; do
        python3 "$check" unpacked.bin
    done
    python3 analysis/map_firmware.py unpacked.bin --thumb
)
```

The checkers read the unpacked image and do not execute or flash firmware. The Thumb census only counts paths reachable from the script's selected seeds, not every recovered or executable instruction.

## Platform and build

- Build target: Bestechnic `best1502p` (ARMv8-M Thumb code with `MSPLIM` and FPU setup, CP support, a separate `sensor_hub` image and a second DAC setup routine). The exact retail chip suffix is not established by the build tag.
- Bluetooth manufacturer ID: `688` (`0x02B0`, Bestechnic)
- RTOS: Keil `RTX V5.5.1` (`KERNEL=RTX5`)
- **Project and integration:** The image contains `Realme Bach` and Tonly module identifiers. Those identify the project and Tonly code, not the contractual ODM relationship by themselves.
- Build info: `SW_VER=1.1.0.90`, `BUILD_DATE=Jul 28 2026 16:38:59`, `REV_INFO=5dd27352-dirty:best1502p`

## Audio codecs

A2DP sink capability descriptors sit at unpacked offset `0x209ebc`. The table contains no LDAC or aptX capability descriptor; neither codec was identified in the static review.

| Codec | Offset | Raw capability bytes | Limits and flags |
| --- | --- | --- | --- |
| LHDC 5.0 (`0x4C35`) | `0x209ec0` | `3a 05 00 00 35 4c 35 06 11 f7 80` | `44.1 / 48 / 96 / 192 kHz`, `16 / 24-bit`, up to `1000 kbps` (`5 ms` frames); `LLESS48K`, `LLESS96K`, `LLESS24BIT`, `LLESS_RAW`, `LL`, `META`, `JAS`, `AR` |
| LHDC v3/v4 (`0x4C33`) | `0x209ecc` | `3a 05 00 00 33 4c 3d c1 a1` | `44.1 / 48 / 96 kHz`, `16 / 24-bit`, up to `900 kbps`; `LL`, `LLAC` (`BES-LLAC-4.0.7`) |
| AAC-LC | `0x209ed8` | `80 01 8c 84 00 00` | `44.1 / 48 kHz`, mono/stereo, VBR, max `262144 bps` (~`262 kbps`) |
| SBC | `0x209ebc` | `3f ff 02 27` | `44.1 / 48 kHz`, bitpool `2–39` (~`251 kbps` at 44.1 kHz or `273 kbps` at 48 kHz, with Joint Stereo, 16 blocks and 8 subbands) |

- **LHDC 5.0:** The owner reports testing lossless without success. The [stock decoder wiring](docs/lhdc-lossless.md) traces the advertised feature into buffer allocation, not selection of a separate decoder. No lossless decoder connection was found in the inspected path; that is not proof of global code absence.
- HFP / SCO calls: CVSD (8 kHz), mSBC (16 kHz), plus an LC3 SWB hook (`bt_callback_cfg_hfp_support_lc3_swb_en`). The LC3 SWB default flag is clear in this image. LE Audio streaming was not verified; BLE services alone do not establish it.
- [Voice recording](docs/voice-audio.md): a verified mono PCM path feeds an Opus encoder without a header and writes to an internal FIFO. This does not establish a transport or availability for every named assistant integration.

## ANC and call ENC

- Hybrid adaptive ANC includes FIR-LMS code in the embedded sensor-hub image, with CP-offload identifiers (`voice_assist_anc_ff_fir_lms_process`, `FIRCHOOSE`, `FIRSWITCH`, `TLANCSETGAIN`) using feedforward (`FF`) and feedback (`FB`) microphones.
- ANC assist routines handle ambient noise adaptation (`voice_assist_noise_adapt_anc_process`), wind detection (`voice_assist_wd_process`), howling detection (`HOWLING_STATUS_INVALID`), and ear-tip leakage testing (`voice_assist_custom_leak_detect_peocess`).
- Call noise suppression uses the 4-channel Elevoc VocPlus neural network (`TWS_3MIC_VPU-11M-ep199`, `mdl.elevoc.ns.xtm_vpu_4ch`) on `CP` with `FF`, `FB`, `TALK`, and bone-conduction `VPU` inputs.

## Sound, sensors, and connectivity

- [Spatial audio](docs/spatial-audio.md): the A2DP PCM path calls the surround stage, with a sample-rate gate and a delayed enable. This is separate from the stubbed factory toggles. No head-tracking path was identified.
- Personalized sound: Oplus/Realme AEQ modules — Hearing Detection (`OPLUS_REALME_HD_V2.6.5`), Hearing Compensation (`OPLUS_REALME_HC_V2.6.5`), and Ear Canal Detection (`OPLUS_REALME_AEQ_V2.2.12`). The [signal-path audit](docs/hearing-and-ear-scan.md) separates the local tone test from the ear scan synchronized between buds.
- EQ and dynamics: multi-band parametric IIR EQ (`PEAK`, `LOWSHELF`, `HIGHSHELF`, `BANDPASS`, `LOWPASS`, `HIGHPASS`, `NOTCH`). The [DRC implementation and its Elevoc preset](docs/audio-gain.md) do not prove that the music path always uses compression. The factory bass toggle names point to stubs; they do not prove a user-facing toggle path.
- Sensors and controls: BES capacitive sensor (`CAPSENSOR`) for touch (`TOUCHSET`), [gesture settings and volume slide](docs/gesture-settings.md) (`GETSLIDE`), and [in-ear wear detection](docs/capsensor.md) (sensor codes 23/24); NTC thermal monitoring (`NTCTEMP`); and [case-related input](docs/peripherals.md) and voltage telemetry.
- Connectivity: BES IBRT TWS with role switching (`ROLESW`), [dual-device multipoint](docs/multipoint.md) (`bt_callback_is_support_multipoint_ibrt`), [A2DP buffering and a post-chopping timer](docs/a2dp-latency-factor.md) (`SET_LATENCYFACTOR`; not proof of a functioning low-latency mode), and Google Fast Pair / finding-related code. The factory `FINDE` label is not evidence that the consumer finding feature is active.

## Русский

Образ штатного OTA-обновления **realme Buds Air 8 Pro 1.1.0.90**. По сведениям автора репозитория, пакет получен из приложения Realme Link на Android. Разбор относится к этому образу, а не ко всем версиям прошивки и ревизиям устройства.

- [Карта образа](docs/firmware-map.ru.md): все области файла, таблица загрузки `sensor_hub`, охват анализа Thumb-кода.
- [Разбор прошивки](docs/firmware-analysis.ru.md): загрузка, RTOS, аудиотракт, Bluetooth и периферия.
- [Функции DSP в sensor_hub](docs/sensor-dsp.ru.md): FIR-LMS, детекторы событий и ветра.
- [Диспетчеризация аудио CP](docs/cp-audio.ru.md) и [создание потоков RTOS](docs/rtos-threads.ru.md).
- [Детекторы событий и ветра](docs/sensor-wind-event.ru.md) и [состояния периферии](docs/peripherals.ru.md).
- [Подготовка коэффициентов EQ](docs/eq-coefficients.ru.md): структура параметров, лимит полос и блоки коэффициентов.
- [Адаптивные коэффициенты FIR](docs/sensor-fir.ru.md), [касания и посадка](docs/capsensor.ru.md), [маршрутизация кнопочных событий](docs/key-dispatch.ru.md).
- [Слуховой тест и сканирование уха](docs/hearing-and-ear-scan.ru.md), [переключение источников multipoint](docs/multipoint.ru.md) и [буферизация A2DP](docs/a2dp-latency-factor.ru.md).
- [Назначения жестов](docs/gesture-settings.ru.md), [громкость и DRC](docs/audio-gain.ru.md).
- [Передача заряда](docs/battery-reporting.ru.md), [аудиотракт звонков](docs/call-audio.ru.md), [жесты звонков](docs/call-gestures.ru.md) и [обработчики сенсорного DSP](docs/sensor-callbacks.ru.md).
- [Встроенные аудиоподсказки](docs/prompt-assets.ru.md): банки SBC и проверенный каталог ресурсов.
- [Генератор карты](analysis/map_firmware.py) только читает распакованный файл. Проверка не требует наушников.
- [Кадры и результаты сенсорного DSP](docs/sensor-frame-processing.ru.md).
- [Звуковые предупреждения о заряде](docs/power-prompts.ru.md).
- [Синхронизация воспроизведения](docs/playback-clock.ru.md).
- [Пространственная обработка PCM](docs/spatial-audio.ru.md).
- [Запуск и остановка A2DP](docs/stream-lifecycle.ru.md).
- [Состояния питания платы](docs/board-power.ru.md).
- [Эхоподавление в sensor_hub](docs/sensor-aec.ru.md).
- [Диспетчеризация событий](docs/runtime-dispatch.ru.md).
- [Очередь аудиоподсказок](docs/prompt-queue.ru.md).
- [Передача PCM из декодера](docs/codec-pcm.ru.md).
- [Указатель по байтам](docs/byte-evidence.ru.md): поиск по смещению и статус доказательности. [Снимок покрытия](docs/coverage-report.ru.md) показывает крупнейшие пробелы.
- [Диспетчеризация аудио CP](docs/cp-resident-audio.ru.md).
- [Посадка и управление воспроизведением](docs/wear-behavior.ru.md).
- [Установка коэффициентов EQ](docs/eq-installation.ru.md).
- [Обработка тихого сигнала](docs/quiet-routing.ru.md).
- [Захват и кодирование речи](docs/voice-audio.ru.md).
- [Передача результатов датчиков на MCU](docs/sensor-results.ru.md).
- [Таблицы данных кодеков](docs/codec-data-map.ru.md).
- [Таблицы преобразований sensor_hub](docs/sensor-tables.ru.md).
- [Инициализируемые данные MCU](docs/init-data-map.ru.md).
- [Границы данных модели CP](docs/cp-model-map.ru.md).
- [Код и таблицы Main RAM2](docs/ram2-map.ru.md).
- [Таблицы данных основного XIP](docs/xip-tables.ru.md).
- [Таблицы частоты и усиления кодека](docs/xip-layout.ru.md).
- [Начальные данные ANC и аудиотракта](docs/init-peripherals.ru.md).
- [Таблицы переходов основного XIP](docs/xip-mixed.ru.md).
- [Код модулей слота CP 0](docs/cp0-code.ru.md).
- [Диспетчеры библиотеки sensor_hub](docs/sensor0-code.ru.md).
- [Таблицы Opus после образа sensor_hub](docs/xip-post-sensor.ru.md).
- [Дополнительные звуковые записи XIP](docs/xip-label-neighbors.ru.md).
- [Данные сегмента 2 sensor_hub](docs/sensor2-data.ru.md).
- [Обработчики периферии в XIP](docs/xip-peripheral-dispatch.ru.md).
- [Данные периферии в XIP](docs/xip-peripheral-data.ru.md).
- [Данные аудиотракта в конце XIP](docs/xip-audio-tail.ru.md).
- [Библиотечные участки слота CP 0](docs/cp0-tail.ru.md).
- [Аудиофункции верхней RAM](docs/upper-ram-audio.ru.md).
- [Библиотечные функции RAM2](docs/ram2-utilities.ru.md).
- [Штатные вспомогательные функции RAM1](docs/ram1-utilities.ru.md).
- [Аудиометки XIP и их вызывающий код](docs/xip-label-dispatch.ru.md).
- [Литералы периферии в XIP](docs/xip-peripheral-literals.ru.md).
- [Колбэки выполнения sensor_hub](docs/sensor0-runtime.ru.md).
- [Таблицы синтеза LLAC](docs/cp6-coefficients.ru.md).
- [Речевые и тактовые функции RAM1](docs/ram1-audio.ru.md).
- [Аудио- и калибровочные записи XIP](docs/xip-label-middle.ru.md).
- [Данные штатного DSP LHDC v5](docs/cp8-data-map.ru.md).
- [Данные реестров аудиомодулей](docs/init-audio-state.ru.md).
- [Таблицы ветвления сенсорного DSP](docs/sensor4-modes.ru.md).
- [Аудиометки раннего участка XIP](docs/xip-label-earlier.ru.md).
- [Границы кода DSP LLAC](docs/cp6-dsp-code.ru.md).
- [Данные сегмента 5 sensor_hub](docs/sensor5-data.ru.md).
- [Начальные записи периферии](docs/init-peripheral-tail.ru.md).
- [Штатные ядра DSP LHDC v5](docs/cp8-dsp-code.ru.md).
- [Вспомогательные функции в конце RAM2](docs/ram2-tail.ru.md).
- [Малые записи sensor_hub](docs/sensor-small-records.ru.md).
- [Аудиофункции базового оверлея CP](docs/cp0-audio-utilities.ru.md).
- [Метки таймеров и аудио в XIP](docs/xip-timer-audio-labels.ru.md).
- [Аудиометки HAL кодека в XIP](docs/xip-codec-hal-labels.ru.md).
- [Аудиоструктуры конечного участка RAM2](docs/ram2-final-audio.ru.md).
- [Данные оверлеев SBC и AAC](docs/sbc-aac-data.ru.md).
- [Литералы и начальные данные аудиотракта CP](docs/cp-resident-data.ru.md).
- [Метки медиапотоков в XIP](docs/xip-media-worker-labels.ru.md).
- [Потребители числовых таблиц LLAC](docs/cp6-numeric-tables.ru.md).
- [Таблицы DSP и их потребители в sensor_hub](docs/sensor2-dsp-tables.ru.md).
- [Начальные записи аудио и периферии](docs/init-audio-peripheral-state.ru.md).
- [Функции голосового DSP в RAM1](docs/ram1-voice-dsp.ru.md).
- [Данные и операции LHDC v5 с фиксированной точкой](docs/cp8-fixed-point-detail.ru.md).
- [Начальные данные интерфейса и аудио](docs/init-ui-audio-defaults.ru.md).
- [Метки локальных потоков ANC и аудио в XIP](docs/xip-anc-worker-labels.ru.md).
- [Вычислительные функции sensor_hub](docs/sensor0-numeric-math.ru.md).
- [Штатные аудиофункции SBC и AAC](docs/sbc-aac-kernels.ru.md).
- [Локальные состояния и функции аудио в XIP](docs/xip-audio-state-islands.ru.md).
- [Вычисления голосового DSP на CP0](docs/cp0-voice-nominal-math.ru.md).
- [Состояние и коэффициенты синтеза LLAC](docs/cp6-synthesis-state.ru.md).
- [Начальное состояние аудио и интерфейса](docs/init-sound-state.ru.md).
- [Константы ANC в sensor_hub](docs/sensor4-anc-constants.ru.md).
- [Функции голосовой обработки в верхней RAM](docs/upper-ram-voice-init.ru.md).
- [Метки потоков кодеков в XIP](docs/xip-codec-worker-labels.ru.md).
- [Преобразование выходных данных LHDC v5](docs/cp8-local-audio-math.ru.md).
- [Начальное состояние ёмкостного датчика](docs/capsensor-state-init.ru.md).
- [Локальное восстановление PCM на CP0](docs/cp0-local-audio-math.ru.md).
- [Арифметика дециматора PCM в sensor_hub](docs/sensor-decimator-math.ru.md).
- [Метки голосового DSP и аудио в XIP](docs/xip-voice-dsp-labels.ru.md).
- [Локальная аудиообработка в XIP](docs/xip-local-audio-math.ru.md).
- [Литералы голосовых фильтров CP0](docs/cp0-voice-filter-literals.ru.md).
- [Метки запуска аудио](docs/xip-media-init-labels.ru.md).
- [Границы параметров фильтров sensor_hub](docs/sensor-filter-parameter-bounds.ru.md).
- [Арифметика LLAC после преобразования](docs/cp6-post-transform-math.ru.md).
- [Записи источников голосовых подсказок](docs/xip-prompt-source-records.ru.md).
- [Начальные значения аудиорегуляторов](docs/init-local-audio-controls.ru.md).
- [Спектральные операции голосового CP0](docs/cp0-voice-bin-kernels.ru.md).
- [Спектральное масштабирование LLAC](docs/cp6-spectral-scale-reconstruction.ru.md).
- [Обратные вызовы тайминга воспроизведения](docs/xip-playback-clock-logic.ru.md).
- [Квантование и состояние FIR в sensor_hub](docs/sensor-fir-quantization.ru.md).
- [Локальный ресемплинг в RAM2](docs/ram2-resample-recurrence.ru.md).
- [Базовый уровень и состояние ёмкостного датчика](docs/capsensor-baseline-math.ru.md).
- [Комплексная постфильтрация на CP0](docs/cp0-complex-audio-gain.ru.md).
- [Перекрытие блоков в LHDC v5](docs/cp8-overlap-reconstruction.ru.md).
- [Преобразование голосового PCM на MCU](docs/main-voice-pcm-adapter.ru.md).
- [Выборки и состояния периферии](docs/peripheral-sampling-state.ru.md).
- [Подготовка сигнала FIR в sensor_hub](docs/sensor-fir-signal-path.ru.md).
- [Чтение локального кольца PCM](docs/xip-local-pcm-worker.ru.md).
- [Локальная подготовка отсчётов LLAC](docs/cp6-local-sample-staging.ru.md).
- [Обновление голосовых статистик CP0](docs/cp0-voice-statistic-update.ru.md).
- [Вывод PCM для звонков на MCU](docs/main-call-pcm-output.ru.md).
- [Локальное состояние уровня заряда](docs/battery-level-state.ru.md).
- [Локальная настройка воспроизведения подсказок](docs/xip-prompt-playback-config.ru.md).
- [Обновление спектрального состояния sensor_hub](docs/sensor-spectral-state-update.ru.md).
- [Вторая локальная ветка перекрытия LHDC v5](docs/cp8-synthesis-overlap-alternative.ru.md).
- [Локальная арифметика анализа голоса на CP0](docs/cp0-voice-analysis-arithmetic.ru.md).
- [Спектральная метрика сходимости sensor_hub](docs/sensor-spectral-metric-readout.ru.md).
- [Локальное усиление PCM для звонков](docs/main-call-gain-processing.ru.md).
- [Локальная обработка отсчётов подсказки](docs/xip-prompt-sample-worker.ru.md).
- [Локальный переход состояния кейса или ношения](docs/case-and-wear-transition.ru.md).
- [Спектральные средние и восстановление сигнала на CP0](docs/cp0-local-spectral-reduction.ru.md).
- [Подготовка PCM на выходе AAC](docs/aac-pcm-local-staging.ru.md).
- [Сглаживание метрики ветра в sensor_hub](docs/sensor-wind-metric-smoothing.ru.md).
- [Готовность звонкового тракта и подготовка PCM](docs/main-call-playback-readiness.ru.md).
- [Арифметика калибровки ёмкостного датчика](docs/capsensor-calibration-arithmetic.ru.md).
- [Целевое усиление звуковых подсказок](docs/xip-prompt-playback-fade.ru.md).
- [Смешивание и масштабирование стереоканалов](docs/xip-spatial-lane-transition.ru.md).
- [Банки FIR и выбор частоты для ANC assist](docs/xip-dsp-coefficient-banks.ru.md).
- [Таблицы состояний шума, ветра и акустической обратной связи](docs/sensor-event-state-labels.ru.md).
- [Обработчики шума и ветра на MCU](docs/main-anc-event-consumers.ru.md).
- [Сброс буферов голосового DSP](docs/xip-voice-buffer-reset.ru.md).
- [Кривые усиления PCM и счётчик шагов](docs/xip-pcm-gain-curves.ru.md).
- [Коррекция кода калибровки ёмкостного датчика](docs/xip-capsensor-adjustment.ru.md).
- [Пороги шума и счётчики переходов](docs/sensor-noise-transitions.ru.md).
- [Оценка утечки по отношению мощностей](docs/sensor-leak-power-ratio.ru.md).
- [Обработка КИХ и история ANC assist](docs/xip-assist-fir-processing.ru.md).
- [Плавное смешивание стереосигнала и расширение при высокой частоте](docs/xip-spatial-transition-control.ru.md).

OTA: **1 454 206 байт**, 19 потоков LZMA1. После распаковки: **2 377 308 байт**. Идентификатор изделия `0x066C12`, контрольная сумма контейнера `0x4E9CC64B`. [Хеши и пример распаковки](#file-metadata). [Статическая проверка](#reproduce-the-static-checks) читает файл и не запускает прошивку.

В бинарнике подтверждаются цель сборки `best1502p`, RTX5, отдельная прошивка `sensor_hub` и пять непустых оверлеев, в том числе Elevoc и четыре варианта декодирования A2DP. В таблице A2DP есть SBC, AAC и два профиля LHDC. Владелец сообщил, что LHDC lossless проверяли и он не заработал. [Проверка связности декодера](docs/lhdc-lossless.ru.md) показала, что флаг влияет на выделение буферов, но не выбирает отдельный декодер в проверенном тракте.

[К английской версии](#english)

# Карта прошивки realme Buds Air 8 Pro 1.1.0.90

[English](firmware-map.md) | Русский · [Разбор прошивки](firmware-analysis.ru.md) · [README](../README.md#русский)

## Что покрыто

Карта распределяет **все 2 377 308 байт** распакованного образа по непересекающимся областям. Это покрытие структуры файла, а не расшифровка каждой функции. В OTA нет предшествующего приложению диапазона флеша `0x000000..0x018000`. Содержимое флеша устройства, отдельная прошивка кейса и заводские данные не считывались.

Сначала запусти [распаковку из README](../README.md#container-format). Затем из корня репозитория:

```sh
python3 analysis/map_firmware.py unpacked.bin
python3 analysis/map_firmware.py unpacked.bin --thumb
```

Первая команда проверяет хеш входа, границы и сплошное покрытие, затем выдаёт SHA-256 отдельных областей. Для второй нужен Capstone; цифры ниже получены с версией 5.0.7. Она следует по прямым вызовам и ветвлениям от проверенных точек в отдельных адресных пространствах. Косвенные вызовы, неразмеченные таблицы переходов и обработчики, назначаемые во время работы, здесь полностью не восстановлены. Исключения: двенадцать проверенных таблиц sensor_hub, две [таблицы форматирования в Main RAM2](ram2-map.ru.md), тринадцать таблиц основного XIP ([три проверены ранее](xip-mixed.ru.md), [шесть таблиц периферии](xip-peripheral-dispatch.ru.md), [три таблицы подсказок](xip-label-dispatch.ru.md) и [одна таблица очереди записи](voice-audio.ru.md)) и одна [таблица слота CP 0](cp0-code.ru.md). Числа не равны ни общему количеству функций, ни числу инструкций, выполненных на устройстве. В смешанных областях ложное декодирование данных возможно.

Дополнительные точки: [потоки RTOS](rtos-threads.ru.md), [диспетчер CP](cp-audio.ru.md), [детекторы событий и ветра](sensor-wind-event.ru.md) и [периферия](peripherals.ru.md).

Чтобы проверить конкретное смещение, используйте [указатель по байтам](byte-evidence.ru.md). В нём отдельно показаны размеченные данные, кандидаты в Thumb-код и неизвестные байты.

## Основной образ

- Начальный переход по смещению `0x10` использует указатель Thumb `0x0c018015`. Начало и нижняя граница стека: `0x2015c000` и `0x20159f00`.
- Подпрограмма `0x0c019d44` **формирует** 110 векторов, а не копирует все 110: первые 16 берёт из `0x0c01a058`, оставшиеся 94 заполняет адресом `0x0c019d39`. Затем переносит VTOR на `0x200b0000`. У CP тот же принцип, но другие адреса: источник `0x2c213f80`, обработчик по умолчанию `0x0c0b33f1`, таблица `0x20010000`. Это начальные значения, не список активных прерываний.
- Пять оверлеев с содержимым: 0 Elevoc, 1 SBC, 4 AAC, 6 LHDC/LLAC, 8 LHDC v5. У семи заглушек по четыре нулевых байта в коде и данных; у слота 12 указатели нулевые. Слоты используют одни окна RAM и исследуются по отдельности. Между банками кода и данных 12 байт нулевого выравнивания.
- Образ инициализируемых данных MCU занимает 25 540 байт и загружается с `0x200c8180`. Нулевая область BSS такого объёма в файле не хранится. Сигнатуры таблиц CRC32, SHA-256 и AES в основном образе идентифицируют константы, а не их назначение и не доказывают шифрование OTA.

## Таблица загрузки sensor_hub

Вложенный образ начинается в `0x1c8e10` и занимает `0x33164` байт. Заголовок указывает начало полезных данных `0x90`, а дескриптор `.code_seg_map` ведёт к таблице `0x48..0x90` (смещения относительно вложенного образа). Подпрограмма на `0x0c0b36ce` перебирает тройки из трёх 32-битных чисел: **адрес назначения, смещение источника, размер**. Шесть областей непрерывно покрывают `0x90..0x33160`, после них ещё четыре байта.

| Запись | Смещение во вложенном образе | Адрес загрузки | Байт | Что видно |
| --- | ---: | ---: | ---: | --- |
| 0 | `0x000090` | `0x20340000` | 97 760 | Входная заглушка читает `0x0054256d` и переходит к коду установки MSP/MSPLIM; кодовое отображение с `0x00540000`. |
| 1 | `0x017e70` | `0x20357de0` | 32 | Короткий участок после записи 0; назначение не установлено. |
| 2 | `0x017e90` | `0x20300140` | 27 500 | Строки и таблицы, в том числе баннер RTX сенсорного ядра. |
| 3 | `0x0330e8` | `0x20306cac` | 120 | Метаданные сборки сенсорного ядра, независимые от основного образа. |
| 4 | `0x01e9fc` | `0x202c0000` | 76 640 | Thumb-код, включая DSP; кодовое отображение с `0x004c0000`. |
| 5 | `0x03155c` | `0x202e0140` | 7 052 | Данные и диагностика. Смещения `0x1fa6d0`, `0x1fa751`, `0x1fab8c` ведут к строкам, а не к функциям ANC. |

Похожая поправка для детектора ветра: `0x1f51e0` содержит строку `wind_identify`. `0x1f4774` находится в Thumb-коде, однако в просмотренном фрагменте это середина последовательности, не подтверждённое начало функции.

## Физические области

Границы в таблице полуоткрытые: конечное смещение не входит в область. Генератор отдельно показывает все слоты оверлеев и их хеши.

| Диапазон | Байт | Область |
| --- | ---: | --- |
| `0x000000..0x000010` | 16 | Заголовок |
| `0x000010..0x0020b0` | 8 352 | Ранняя загрузка XIP |
| `0x0020b0..0x00b5a8` | 38 136 | SRAM 1 |
| `0x00b5a8..0x019b88` | 58 848 | SRAM 2 |
| `0x019b88..0x01d0c8` | 13 632 | Верхний SRAM |
| `0x01d0c8..0x01dc40` | 2 936 | Резидентная часть CP |
| `0x01dc40..0x01dca8` | 104 | Инициализируемые данные CP |
| `0x01dca8..0x042174` | 148 684 | Код оверлеев CP |
| `0x042174..0x042180` | 12 | Выравнивание |
| `0x042180..0x05bc6c` | 105 196 | Данные оверлеев CP |
| `0x05bc6c..0x1c8e10` | 1 495 460 | XIP до sensor_hub |
| `0x1c8e10..0x1fbf74` | 209 252 | Вложенный образ sensor_hub |
| `0x1fbf74..0x23e104` | 270 736 | XIP после sensor_hub |
| `0x23e104..0x2444c8` | 25 540 | Инициализируемые данные MCU |
| `0x2444c8..0x24465c` | 404 | Метаданные основной сборки и хвост |

## Статический обход Thumb

В этом проходе добавлены проверенные точки DSP и 14 указателей в каждом из четырёх аудиооверлеев. Для sensor_hub учтены [пять колбэков захвата, обработчик CP task 8 и таблица выбора ID захвата](sensor-callbacks.ru.md). Это добавило 16 846 уникальных байт в обход; число не означает, что вся посещённая область разобрана вручную. Для [пространственной обработки](spatial-audio.ru.md) используется начало функции, а не вторая половина одной из её инструкций. В карту резидентного CP добавлены проверенные [входы приёма, завершения отправки и обработки очереди](cp-resident-audio.ru.md). Результат по каждому слоту считается отдельно. В [одном проверенном участке CP0](cp0-tail.ru.md) обход останавливается на вызовах без возврата, чтобы не декодировать следующие за ними литералы.

| Контекст | Начальные точки | Начальные точки и уникальные цели прямых вызовов | Инструкции | Уникальные байты |
| --- | ---: | ---: | ---: | ---: |
| Main MCU | 351 | 3718 | 210999 | 575964 |
| Sensor hub | 55 | 520 | 51079 | 150514 |
| CP base | 12 | 13 | 489 | 1204 |
| CP overlay 0 | 59 | 162 | 17195 | 52474 |
| CP overlay 1 | 15 | 35 | 1186 | 3048 |
| CP overlay 4 | 17 | 53 | 1521 | 3912 |
| CP overlay 6 | 15 | 100 | 16305 | 49374 |
| CP overlay 8 | 18 | 101 | 12002 | 33970 |

Дальше остаются косвенные вызовы и таблицы переходов, границы функций в смешанных XIP-областях и полная схема вызовов DSP в sensor_hub. Функции, которые зависят от реального соединения, по этой карте не подтверждаются.


## Что разобрано и что осталось

| Подсистема | Подтверждено | Следующий шаг |
| --- | --- | --- |
| OTA и загрузка | Границы всех физических областей и проверка блоков | Сравнить с другими версиями при наличии других образов |
| Основное ядро | Загрузка, 26 мест создания потоков, [EQ](eq-coefficients.ru.md), [кнопочные события](key-dispatch.ru.md) и [HD/HC/ECD](hearing-and-ear-scan.ru.md) | Восстановить таблицы регистрации, оставшиеся границы XIP и вызовы драйверов |
| Sensor hub | Таблица загрузки, входы DSP, ресэмплинг, спектр, история ветра, [коэффициенты FIR](sensor-fir.ru.md) и [граф вызовов DSP](sensor-callbacks.ru.md) | Остальные структуры данных и неразрешённые косвенные вызовы |
| CP и кодеки | Пять оверлеев, [очереди и операции](codec-operations.ru.md) четырёх декодеров, [усиление и DRC](audio-gain.ru.md), [буферизация A2DP](a2dp-latency-factor.ru.md) | Восстановить таблицы вызовов CP и границы кода в остальных оверлеях |
| Bluetooth и периферия | [Переключение источников multipoint](multipoint.ru.md), [настройки жестов](gesture-settings.ru.md), [распознавание посадки](capsensor.ru.md), [заряд](battery-reporting.ru.md), [аудиотракт звонков](call-audio.ru.md) и [жесты звонков](call-gestures.ru.md); [Звуковые предупреждения о заряде](power-prompts.ru.md); [Состояния питания платы](board-power.ru.md); [Очередь аудиоподсказок](prompt-queue.ru.md); [Посадка и управление воспроизведением](wear-behavior.ru.md) | Проверять реальное поведение отдельно по трассам или замерам |

### Разбор по ядрам и темам

<details>
<summary>Основное ядро</summary>

**Воспроизведение, A2DP и оверлеи кодеков**

- [A2DP: два таймера на 10 секунд с разными задачами](xip-a2dp-two-timer-state.ru.md)
- [Запуск аудио: таймер и точные маски готовности](xip-audio-trigger-timer.ru.md)
- [PCM: расчёт периода полубуфера и сравнение со счётчиком](xip-stream-half-buffer-timing.ru.md)
- [Блокировки при синхронизации воспроизведения и арифметика ПИД](xip-playback-sync-records.ru.md)
- [Анализ аудио: почему при значении 1 000 таймер не запускается](xip-audio-analysis-timer.ru.md)
- [Синхронизация воспроизведения: история и входы ПИД](xip-playback-difference-history.ru.md)
- [Музыка и звонки: локальные счётчики интервалов](xip-local-audio-interval-counters.ru.md)
- [Две разности отсчётов при синхронизации воспроизведения](xip-playback-clock-differences.ru.md)
- [Дробный шаг частоты для воспроизведения и записи](xip-codec-fractional-step.ru.md)
- [LLAC: обёртка возведения в степень в RAM2](ram2-cp6-power-wrapper.ru.md)
- [RAM2: расчёт степени десяти в CP6 и CP0](ram2-base10-power-core.ru.md)

**Эквалайзер, усиление и пространственный звук**

- [Компенсация слуха: пределы усиления и выбор класса](xip-hearing-compensation-gain-policy.ru.md)
- [Синтез и изменение громкости тестового тона](xip-hearing-tone-renderer.ru.md)
- [Спектр и усреднение при сканировании уха](xip-ear-scan-spectrum.ru.md)
- [Сканирование уха: сглаживание и проверка знаков](xip-ear-scan-spectrum-smoothing.ru.md)
- [Сканирование уха: границы частоты, усиления и добротности](xip-ear-scan-local-eq-row-limits.ru.md)
- [Сканирование уха: сортировка и совпадения](xip-ear-scan-local-row-ordering.ru.md)
- [Сканирование уха: отбор участков для коррекции](xip-ear-scan-local-run-candidates.ru.md)
- [Верхняя область ОЗУ: вещественное БПФ и зеркальные пары](upper-ram-real-fft-forward-fold.ru.md)
- [Коррекция слухового профиля в эквалайзере воспроизведения](hearing-compensation-playback-eq.ru.md)
- [Коэффициенты полочных фильтров коррекции слуха](hearing-compensation-shelf-coefficients.ru.md)
- [Установка коэффициентов EQ](eq-installation.ru.md)
- [Добавление шести полос эквалайзера и пределы усиления](xip-playback-six-band-overlay.ru.md)
- [Опорный профиль эквалайзера и поправка усиления](xip-playback-eq-reference-preset.ru.md)
- [Вычисление синуса и косинуса для эквалайзера](xip-f32-eq-trig-kernels.ru.md)
- [Приведение аргумента в ветви эквалайзера с binary32](xip-f32-medium-angle-reduction.ru.md)
- [Динамический эквалайзер типа 8: все пять коэффициентов](xip-type8-eq-coefficients.ru.md)
- [Типы эквалайзера 9 и 10: округление коэффициентов](xip-type9-type10-eq-coefficients.ru.md)
- [Порядок вычисления отсчётов и состояние динамического эквалайзера](upper-ram-deq-output-biquad.ru.md)
- [Уровни и состояние отдельных полос динамического эквалайзера](upper-ram-deq-band-analysis.ru.md)
- [Начальные усиления и коэффициенты огибающей динамического эквалайзера](xip-deq-setup-envelope-coefficients.ru.md)
- [Динамический эквалайзер: размеры и время жизни буферов](xip-playback-deq-workspaces.ru.md)
- [Динамический эквалайзер: фильтры анализа и общая история](xip-deq-analysis-band-constructor.ru.md)
- [Динамический эквалайзер: от синтетического входа до фильтрации](deq-synthetic-numeric-chain.ru.md)
- [Выход динамического эквалайзера в 16- и 24-битном PCM](deq-synthetic-pcm-output.ru.md)
- [Данные аудиотракта в конце XIP](xip-audio-tail.ru.md)
- [Уровень и сглаживание усиления динамического эквалайзера](xip-dynamic-eq-gain-update.ru.md)
- [Смешивание и отключение динамического эквалайзера](ram2-playback-dynamic-eq-blend.ru.md)
- [Выбор и дублирование каналов динамического эквалайзера](ram2-playback-eq-lane-adapter.ru.md)
- [Пространственный звук: линии задержки и обратная связь](xip-spatial-delay-rings.ru.md)
- [Пространственный звук: фильтр перед линиями задержки](xip-spatial-delay-prefilter.ru.md)
- [Пространственный звук: смешивание пар линий задержки](xip-spatial-delay-pair-mix.ru.md)
- [Пространственный звук: какие буферы очищаются при переключении](xip-spatial-transition-clears.ru.md)
- [Пространственный КИХ: выделение и освобождение буферов](xip-spatial-fir-workspace-lifetime.ru.md)
- [Пространственный звук: два блока через линии задержки](xip-spatial-delay-block-replay.ru.md)
- [Пространственный звук: ёмкость буферов и порядок каналов](xip-spatial-delay-scratch-lifetime.ru.md)
- [Смешивание и масштабирование стереоканалов](xip-spatial-lane-transition.ru.md)
- [Плавное смешивание стереосигнала и расширение при высокой частоте](xip-spatial-transition-control.ru.md)
- [Кривые усиления PCM и счётчик шагов](xip-pcm-gain-curves.ru.md)
- [Децибелы, линейное усиление и отключение звука](xip-playback-db-linear-gain.ru.md)
- [Преобразование усиления записи, основного выхода и DAC2](xip-codec-gain-quantizers.ru.md)
- [Уровень воспроизведения и коэффициенты огибающей](xip-playback-level-envelope.ru.md)
- [Программное усиление от обработчика до отсчётов PCM](xip-playback-software-gain-route.ru.md)
- [Усиление PCM в раздельных каналах данных](xip-pointer-array-pcm-gain.ru.md)
- [Воспроизведение: основной и дополнительный слоты усиления](xip-playback-gain-handle-lifecycle.ru.md)
- [Логарифм и экспонента в регулировке усиления PCM](ram2-pcm-log-exp.ru.md)
- [Выбор ЦАП и частоты воспроизведения](xip-playback-dac-rate-paths.ru.md)
- [Проверка смещения ЦАП и усиление при воспроизведении](xip-playback-dc-compensation.ru.md)
- [Ступени аналогового усиления и цифровая компенсация](xip-analog-input-gain-balance.ru.md)
- [Маски входов и порядок каналов захвата](xip-input-path-config.ru.md)
- [Обратные вызовы тайминга воспроизведения](xip-playback-clock-logic.ru.md)
- [Локальный ресемплинг в RAM2](ram2-resample-recurrence.ru.md)
- [RAM2: прореживание четырёх каналов и порядок округления](ram2-four-lane-decimator-replay.ru.md)
- [Чтение локального кольца PCM](xip-local-pcm-worker.ru.md)
- [Захват голоса: допуск блока и позиции в кольце PCM](xip-voice-pcm-capture-admission.ru.md)
- [Локальный буфер PCM: запись, переход через конец и сброс](upper-ram-voice-pcm-ring-append.ru.md)
- [RAM2: повторение отсчётов перед фильтрацией](ram2-rate-expansion.ru.md)
- [Позиция в кольцевом аудиобуфере по снимку RAM2](ram2-audio-ring-position.ru.md)
- [Локальная аудиообработка в XIP](xip-local-audio-math.ru.md)
- [Аудиофункции верхней RAM](upper-ram-audio.ru.md)
- [Пространственный КИХ: обратный порядок коэффициентов и история блоков](upper-ram-spatial-fir-block.ru.md)
- [Пространственный звук: фильтрация и прореживание при высокой частоте](xip-spatial-high-rate-decimation.ru.md)
- [Речевые и тактовые функции RAM1](ram1-audio.ru.md)
- [Частота при запуске: запросы и таймер](xip-boot-clock-request.ru.md)
- [Данные реестров аудиомодулей](init-audio-state.ru.md)
- [Аудиоструктуры конечного участка RAM2](ram2-final-audio.ru.md)
- [Локальные состояния и функции аудио в XIP](xip-audio-state-islands.ru.md)
- [Эквалайзер звонков: 14 активных и 26 свободных позиций](xip-call-playback-eq-template.ru.md)
- [Начальное состояние аудио и интерфейса](init-sound-state.ru.md)

**Звонки, обработка речи и CP0**

- [Таймеры местного сигнала вызова и их отмена](xip-local-ringtone-timers.ru.md)
- [Рабочая память mSBC и CVSD: выделение и освобождение](xip-call-codec-workspaces.ru.md)
- [PCM звонков: два преобразователя частоты для 8 кГц](xip-call-plc-resampler-pair.ru.md)
- [Списки голосовых модулей и порядок настроек](voice-module-registry.ru.md)
- [Преобразование голосового PCM на MCU](main-voice-pcm-adapter.ru.md)
- [Порядок каналов PCM звонка при передаче в RAM1](ram1-voice-pcm-handoff.ru.md)
- [Ключи входов и выхода голосового тракта](xip-voice-graph-interface.ru.md)
- [Вывод PCM для звонков на MCU](main-call-pcm-output.ru.md)
- [Локальное усиление PCM для звонков](main-call-gain-processing.ru.md)
- [Готовность звонкового тракта и подготовка PCM](main-call-playback-readiness.ru.md)
- [Буферы и связи между модулями обработки звонков](xip-voice-route-buffers.ru.md)
- [Порядок вызовов в голосовом тракте и преобразование в PCM](xip-voice-process-order.ru.md)
- [Размеры рабочих областей голосового тракта](voice-workspace-sizing.ru.md)
- [Функции голосового DSP в RAM1](ram1-voice-dsp.ru.md)
- [Формирование луча: пять штатных параметров и их применение](cp0-beamformer-stock-parameters.ru.md)
- [Усиление и фильтр высоких частот на голосовом входе](xip-input-plugin-process.ru.md)
- [История и определение звуковой обстановки](xip-voice-scene-analysis.ru.md)
- [Преобразование форматов речевых отсчётов](xip-voice-format-conversion.ru.md)
- [Входные каналы оконного преобразования Фурье](xip-voice-stft-analysis-module.ru.md)
- [Эхоподавление в звонках: опорный уровень и условие обновления](xip-lec-reference-update-gate.ru.md)
- [Обратное преобразование и перекрытие речевых блоков](xip-stft-synthesis-lanes.ru.md)
- [Плавная смена профилей голосового эквалайзера](xip-multi-eq-transitions.ru.md)
- [Усиление и сглаживание в компрессоре для звонков](xip-call-drc-gain.ru.md)
- [Захват и кодирование речи](voice-audio.ru.md)
- [Функции голосовой обработки в верхней RAM](upper-ram-voice-init.ru.md)
- [Сброс буферов голосового DSP](xip-voice-buffer-reset.ru.md)
- [Постфильтр CP0: штатные входы усиления и центры полос](cp0-postfilter-stock-gain-maps.ru.md)
- [Рабочая память обработки речи и копирование с перекрытием в STFT](ram1-voice-work-and-overlap-copy.ru.md)

**Голосовой DSP: 18 операторов в прошивке**

- [Оператор среднего квадрата и его конструктор](xip-mean-square-operator.ru.md)
- [MEAN: усреднение нескольких входных буферов](xip-mean-operator.ru.md)
- [ADD: масштабирование и знаковый результат](xip-add-operator.ru.md)
- [CHUNK: разбиение выходных данных](xip-chunk-operator.ru.md)
- [CONCAT: способы объединения данных](xip-concat-operator.ru.md)
- [FEATNORM: нормализация по среднеквадратичному значению строки](xip-feature-normalization.ru.md)
- [DEPTH_CONV1: настройка и передача данных на вычисление](xip-depth-conv1-operator.ru.md)
- [LAYER_NORM2: статистика по строкам](xip-layer-normalization.ru.md)
- [FC: размещение входных и выходных данных](xip-fc-operator.ru.md)
- [LSTM: настройка и локальное состояние](xip-lstm-operator.ru.md)
- [B_GRU: настройка и локальное состояние](xip-bgru-operator.ru.md)
- [DSTCN_DSCNN: настройка и проход по кадрам](xip-dstcn-dscnn-operator.ru.md)
- [TCN: настройка и проход по кадрам](xip-tcn-operator.ru.md)

**ANC, ветер, утечка и классификация шума**

- [Восемь модулей ANC: маски настройки и частоты обработки](assist-registration.ru.md)
- [Помощники ANC: проверка частоты и группы входов](xip-assist-rate-dispatch.ru.md)
- [Запуск и спектральный анализ основного модуля ANC](xip-anc-assist-core.ru.md)
- [Конфигурация ANC: разобранные поля и пробелы](assist-config-coverage.ru.md)
- [Общие поля настройки ANC и условия обработки](xip-anc-assist-config-prefix.ru.md)
- [Частичные обновления перед полным копированием конфигурации](xip-anc-assist-update-copy.ru.md)
- [Метки локальных потоков ANC и аудио в XIP](xip-anc-worker-labels.ru.md)
- [Обработчики шума и ветра на MCU](main-anc-event-consumers.ru.md)
- [Обработчики ветра и KWS: маски и PCM](xip-wd-kws-local-callbacks.ru.md)
- [PNC и расчёт утечки в custom_leak_detect](xip-pnc-custom-leak-assist.ru.md)
- [Обработчик утечки FIR и его флаг настройки](xip-fir-anc-leak-assist.ru.md)
- [Настройка анализа шума и поля результата](xip-noise-assist-setup.ru.md)
- [Пороги шума, период опроса и взвешенная оценка](xip-noise-assist-score.ru.md)
- [Выбор параметров для ветра и утечки](xip-anc-assist-leak-wd-config.ru.md)
- [Опорный сигнал: обработчик, число отсчётов и частота](xip-pilot-reference-callback.ru.md)
- [Задержка опорного сигнала и пороги тренда](xip-anc-assist-pilot-config.ru.md)
- [Модуль ветра: цель и пошаговое обновление](xip-wd-guarded-state-step.ru.md)
- [Фаза опорного сигнала и таблица четверти периода](xip-pilot-quarter-wave.ru.md)
- [Интерполяция опорного сигнала и история фильтра](xip-anc-assist-interpolation.ru.md)
- [Пять входных каналов и два звена ФВЧ](xip-fir-assist-front-end.ru.md)
- [Банки FIR и выбор частоты для ANC assist](xip-dsp-coefficient-banks.ru.md)
- [Обработка КИХ и история ANC assist](xip-assist-fir-processing.ru.md)
- [Фазы интерполяции КИХ и история отсчётов](xip-assist-fir-interpolation.ru.md)
- [Таблица усиления ANC и выбор пары значений](xip-anc-local-gain-lookup.ru.md)
- [Банки БИХ-фильтров ANC и единичные секции](xip-anc-iir-bank-preparation.ru.md)
- [Записи режимов ANC и маски присутствия](xip-anc-mode-records.ru.md)
- [Банки усиления ANC и нарастание за 512 шагов](xip-anc-gain-banks.ru.md)
- [Затухание ANC и сброс позиции во всех банках](xip-anc-fade-and-slot-reset.ru.md)
- [Очередь ANC: пять внутренних ветвей обработки](xip-anc-mailbox-dispatch.ru.md)
- [ANC: когда выполняются обе плавные фазы?](xip-anc-mode-transition-matrix.ru.md)
- [Захват ANC: локальная настройка и обработчик результата](xip-anc-local-capture-setup.ru.md)
- [Настройка звука MCPP: пять мьютексов приложения](xip-mcpp-audio-synchronization.ru.md)

**Касания, посадка, заряд и кейс**

- [Кейс, установка в гнездо и ношение: фильтрация событий](xip-bud-debounce-timer.ru.md)
- [Временные условия ёмкостных жестов и выбор кандидата](capsensor-gesture-timing.ru.md)
- [Определение посадки: обновление опорных значений и скользящие средние](capsensor-wear-working-differences.ru.md)
- [Определение посадки: медианы короткой и длинной истории](capsensor-wear-median-stability.ru.md)
- [Кандидаты состояния посадки и отдельные счётчики подтверждения](capsensor-wear-persistence.ru.md)
- [Пороги посадки, повторный опрос и вызов обработчика](capsensor-wear-threshold-handoff.ru.md)
- [Ёмкостный датчик: сортировка полей и готовность данных](capsensor-sample-snapshot.ru.md)
- [Определение посадки: две проверки стабильности истории](capsensor-wear-history-stability.ru.md)
- [Подавление дребезга: устойчивые состояния и сбросы](xip-key-debounce-state.ru.md)
- [Уровень заряда: три отдельных счётчика условий](xip-battery-local-qualification.ru.md)
- [Вход кейса: опрос и подавление повторных событий](xip-case-sample-latch-join.ru.md)
- [Управление по датчику ношения: три разных интервала](xip-wear-media-timing.ru.md)
- [Начальные данные ANC и аудиотракта](init-peripherals.ru.md)
- [Начальные записи периферии](init-peripheral-tail.ru.md)
- [Начальные записи аудио и периферии](init-audio-peripheral-state.ru.md)
- [Начальные данные интерфейса и аудио](init-ui-audio-defaults.ru.md)
- [Начальное состояние ёмкостного датчика](capsensor-state-init.ru.md)
- [Начальные значения аудиорегуляторов](init-local-audio-controls.ru.md)
- [Базовый уровень и состояние ёмкостного датчика](capsensor-baseline-math.ru.md)
- [Выборки и состояния периферии](peripheral-sampling-state.ru.md)
- [История NTC: исходные отсчёты и классификация температуры](xip-ntc-sample-window.ru.md)
- [Локальное состояние уровня заряда](battery-level-state.ru.md)
- [Уровень заряда: накопитель и целочисленные шаги](xip-battery-gauge-accumulator.ru.md)
- [Отсчёты батареи: среднее по пяти значениям и грубая оценка заряда](xip-battery-sample-window.ru.md)
- [Опрос батареи: один таймер и два запрашиваемых периода](xip-battery-sample-cadence.ru.md)
- [События подключения питания: подтверждение и перезапуск таймера](xip-battery-plug-debounce.ru.md)
- [Локальный переход состояния кейса или ношения](case-and-wear-transition.ru.md)
- [Общая очередь таймеров приложения](xip-app-timer-queue.ru.md)
- [Арифметика калибровки ёмкостного датчика](capsensor-calibration-arithmetic.ru.md)
- [Коррекция кода калибровки ёмкостного датчика](xip-capsensor-adjustment.ru.md)

**Голосовые подсказки и управление звуком**

- [Флаг времени воспроизведения и защитный таймер подсказок](xip-playback-timer-records.ru.md)
- [Записи источников голосовых подсказок](xip-prompt-source-records.ru.md)
- [Локальная настройка воспроизведения подсказок](xip-prompt-playback-config.ru.md)
- [Частота воспроизведения подсказки из 12-байтовой записи](xip-prompt-rate-config.ru.md)
- [Поток подсказок: запуск, затухание и остановка](xip-prompt-stream-lifecycle.ru.md)
- [Завершение затухания PCM: три подходящих прохода](xip-aux-pcm-fade-completion.ru.md)
- [Локальная обработка отсчётов подсказки](xip-prompt-sample-worker.ru.md)
- [Целевое усиление звуковых подсказок](xip-prompt-playback-fade.ru.md)
- [Локальные метки звука и управления](xip-audio-ui-labels.ru.md)

**Области памяти и размещение кода**

- [Таймеры RTX: сроки, очередь и вызов обработчиков](rtx-timer-callback-queue.ru.md)
- [RTX: записи 21 потока и память для стеков](rtx-thread-descriptor-index.ru.md)
- [Объекты AudioFlinger и имена операций](xip-audioflinger-records.ru.md)
- [Диспетчеризация событий](runtime-dispatch.ru.md)
- [Инициализируемые данные MCU](init-data-map.ru.md)
- [Код и таблицы Main RAM2](ram2-map.ru.md)
- [Приведение аргумента синуса и косинуса в RAM2](ram2-f64-medium-angle-reduction.ru.md)
- [Полиномиальные ядра синуса и косинуса в RAM2](ram2-f64-trig-kernels.ru.md)
- [Таблицы данных основного XIP](xip-tables.ru.md)
- [Таблицы частоты и усиления кодека](xip-layout.ru.md)
- [Таблицы переходов основного XIP](xip-mixed.ru.md)
- [Таблицы Opus после образа sensor_hub](xip-post-sensor.ru.md)
- [Обработчики периферии в XIP](xip-peripheral-dispatch.ru.md)
- [Данные периферии в XIP](xip-peripheral-data.ru.md)
- [Библиотечные функции RAM2](ram2-utilities.ru.md)
- [Штатные вспомогательные функции RAM1](ram1-utilities.ru.md)
- [Литералы периферии в XIP](xip-peripheral-literals.ru.md)
- [Вспомогательные функции в конце RAM2](ram2-tail.ru.md)
- [RAM2 и датчик: семь совпадающих половинных окон](ram2-mirrored-half-window-bank.ru.md)
- [Основной процессор и датчик: четыре совпадающих набора БИХ](ram2-mirrored-iir-resampler-presets.ru.md)

**Диагностические строки и ссылки из кода**

- [Дополнительные звуковые записи XIP](xip-label-neighbors.ru.md)
- [Аудиометки XIP и их вызывающий код](xip-label-dispatch.ru.md)
- [Аудио- и калибровочные записи XIP](xip-label-middle.ru.md)
- [Аудиометки раннего участка XIP](xip-label-earlier.ru.md)
- [Метки таймеров и аудио в XIP](xip-timer-audio-labels.ru.md)
- [Аудиометки HAL кодека в XIP](xip-codec-hal-labels.ru.md)
- [Метки медиапотоков в XIP](xip-media-worker-labels.ru.md)
- [Метки потоков кодеков в XIP](xip-codec-worker-labels.ru.md)
- [Метки голосового DSP и аудио в XIP](xip-voice-dsp-labels.ru.md)
- [Метки запуска аудио](xip-media-init-labels.ru.md)

</details>

<details>
<summary>Sensor hub</summary>

**Звонки, обработка речи и CP0**

- [Эхоподавление в sensor_hub](sensor-aec.ru.md)
- [Эхоподавление на датчике: спектральный прогноз](sensor-aec-spectral-synthesis.ru.md)
- [Эхоподавление на датчике: порядок обновления коэффициентов](sensor-aec-weight-update-order.ru.md)

**ANC, ветер, утечка и классификация шума**

- [Кадры и результаты сенсорного DSP](sensor-frame-processing.ru.md)
- [Передача результатов датчиков на MCU](sensor-results.ru.md)
- [Таблицы ветвления сенсорного DSP](sensor4-modes.ru.md)
- [Константы ANC в sensor_hub](sensor4-anc-constants.ru.md)
- [Таблицы состояний шума, ветра и акустической обратной связи](sensor-event-state-labels.ru.md)
- [Статус ветра во время перехода](sensor-wind-pending-transitions.ru.md)
- [Сглаживание метрики ветра в sensor_hub](sensor-wind-metric-smoothing.ru.md)
- [Тональные пики и четыре условия обнаружения свиста](sensor-tone-peak-classification.ru.md)
- [Пороги шума и счётчики переходов](sensor-noise-transitions.ru.md)
- [Оценка утечки по отношению мощностей](sensor-leak-power-ratio.ru.md)
- [Детектор ближней речи и условие ANC](sensor-near-speech-metric.ru.md)

**Сигнальный процессор датчиков, КИХ и анализ спектра**

- [КИХ датчика: какие коэффициенты читает квантователь](sensor-fir-tap-layout-and-raw-quantization.ru.md)
- [КИХ датчика: расчёт отношения мощностей](sensor-fir-power-ratio-report.ru.md)
- [Оценка Tonly: точные границы между четырьмя эталонами](sensor-tonly-nearest-reference.ru.md)
- [Оценка Tonly: комплексное деление и усреднение логарифмов](sensor-tonly-ratio-aggregation.ru.md)
- [Таблицы преобразований sensor_hub](sensor-tables.ru.md)
- [Диспетчеры библиотеки sensor_hub](sensor0-code.ru.md)
- [Данные сегмента 2 sensor_hub](sensor2-data.ru.md)
- [Колбэки выполнения sensor_hub](sensor0-runtime.ru.md)
- [PCM датчика: три потока и подсчёт отсчётов](sensor-stream-pcm-contract.ru.md)
- [Данные сегмента 5 sensor_hub](sensor5-data.ru.md)
- [Малые записи sensor_hub](sensor-small-records.ru.md)
- [Таблицы DSP и их потребители в sensor_hub](sensor2-dsp-tables.ru.md)
- [Вычислительные функции sensor_hub](sensor0-numeric-math.ru.md)
- [Приближения десятичной степени и логарифма для усиления и оценки шума](sensor-base10-approximations.ru.md)
- [Арифметика дециматора PCM в sensor_hub](sensor-decimator-math.ru.md)
- [Повторение отсчётов и порядок фильтрации на сенсорном ядре](sensor-rate-expansion.ru.md)
- [Частотная характеристика передискретизации датчика](sensor-resampler-response.ru.md)
- [Замена секции БИХ на половине частоты дискретизации](sensor-biquad-nyquist-fallback.ru.md)
- [Границы параметров фильтров sensor_hub](sensor-filter-parameter-bounds.ru.md)
- [Квантование и состояние FIR в sensor_hub](sensor-fir-quantization.ru.md)
- [КИХ датчика: полная свёртка и сохранённая часть](sensor-fir-coefficient-convolution.ru.md)
- [Подготовка сигнала FIR в sensor_hub](sensor-fir-signal-path.ru.md)
- [КИХ датчика: накопление при обучении и история отсчётов](sensor-training-fir-accumulation.ru.md)
- [Обновление спектрального состояния sensor_hub](sensor-spectral-state-update.ru.md)
- [Спектральная метрика сходимости sensor_hub](sensor-spectral-metric-readout.ru.md)
- [Время обработки и счётчики отчёта сенсорного DSP](sensor-dsp-reporting.ru.md)
- [КИХ датчика: один замер на вызов](sensor-fir-stream-profiler.ru.md)
- [Выбор типа и усиление биквадратного фильтра датчика](sensor-biquad-design.ru.md)
- [Биквадратные секции датчика: полосовые, режекторные и всепропускающие фильтры](sensor-biquad-band-notch-allpass.ru.md)
- [Биквадратные секции датчика: пиковый и полочные фильтры](sensor-biquad-peak-and-shelves.ru.md)
- [Дополнительное усиление в эхокомпенсаторе сенсорного ядра](sensor-aec-optional-gain.ru.md)
- [Получение коэффициентов фильтра из эхокомпенсатора датчика](sensor-aec-tap-extraction.ru.md)
- [Эхокомпенсация: веса секций фильтра](sensor-aec-partition-weights.ru.md)
- [Эхоподавление датчика: обновление весов секций](sensor-aec-adaptive-partition-scales.ru.md)
- [Расположение входов и выходов вещественного БПФ датчика](sensor-real-fft-forward-layout.ru.md)
- [Вещественное БПФ датчика: пары внутренних отсчётов спектра](sensor-real-fft-interior-pairs.ru.md)
- [Упорядоченные обмены и перестановка разрядов БПФ датчика](sensor-fft-permutation.ru.md)
- [Комплексное БПФ датчика: первый этап и 64-точечное ядро](sensor-complex-fft-radix-entry.ru.md)
- [БПФ датчика: ядро по основанию 8 и операции с одним округлением](sensor-complex-fft-radix8-butterfly.ru.md)
- [Комплексное БПФ датчика: проверка преобразования целиком](sensor-complex-fft-composition.ru.md)
- [Счётчики этапов FIR и обновление коэффициентов](sensor-fir-stage-config.ru.md)
- [КИХ датчика: усиление при калибровке и повторная установка цели](sensor-fir-calibrated-gain-replay.ru.md)
- [КИХ датчика: обращение 320 коэффициентов и квантование](sensor-fir-generated-bank-q15.ru.md)
- [Состояние контроллера КИХ и периодичность диагностики](sensor-fir-controller-snapshot.ru.md)
- [Рабочая память обработки событий и эхокомпенсации](sensor-event-aec-workspaces.ru.md)
- [Эхоподавление датчика: масштабы входа и округление выхода](sensor-aec-capture-numeric-contract.ru.md)
- [План БПФ для событий и расчёт поворотных множителей](sensor-event-fft-plan.ru.md)
- [БПФ датчика: граница чётного участка на этапе по основанию 4](sensor-event-radix4-even-span.ru.md)
- [Мощность оконного сигнала и опорный уровень](sensor-event-window-power.ru.md)
- [Энергия перекрывающихся окон по фазам шага](sensor-window-overlap-energy.ru.md)

</details>

<details>
<summary>CP и кодеки</summary>

**Воспроизведение, A2DP и оверлеи кодеков**

- [Синхронизация воспроизведения](playback-clock.ru.md)
- [Запуск и остановка A2DP](stream-lifecycle.ru.md)
- [Передача PCM из декодера](codec-pcm.ru.md)
- [Диспетчеризация аудио CP](cp-resident-audio.ru.md)
- [Таблицы данных кодеков](codec-data-map.ru.md)
- [Литералы и начальные данные аудиотракта CP](cp-resident-data.ru.md)
- [Данные оверлеев SBC и AAC](sbc-aac-data.ru.md)
- [Штатные аудиофункции SBC и AAC](sbc-aac-kernels.ru.md)
- [Рабочая запись PCM и заголовок выхода SBC](sbc-pcm-work-record.ru.md)
- [Подготовка PCM на выходе AAC](aac-pcm-local-staging.ru.md)
- [Выход AAC: два способа подсчёта байтов PCM](aac-pcm-info-bridge.ru.md)
- [Таблицы синтеза LLAC](cp6-coefficients.ru.md)
- [Границы кода DSP LLAC](cp6-dsp-code.ru.md)
- [Преобразование восьми пар и округление в LLAC](cp6-radix8-butterfly.ru.md)
- [Этап LLAC из 15 пар: выходы 0, 5 и 10](cp6-radix15-third-harmonics.ru.md)
- [Этап LLAC из 15 пар: выходы 3, 6, 9 и 12](cp6-radix15-fifth-harmonics.ru.md)
- [Этап LLAC из 15 пар: остальные восемь выходов и полная сверка](cp6-radix15-mixed-outputs.ru.md)
- [LLAC: полное преобразование 120 пар и порядок выходов](cp6-r120-joined-transform.ru.md)
- [Повороты вокруг преобразования 120 пар в LLAC](cp6-r120-rotation-wrapper.ru.md)
- [Преобразование десяти пар в 110-точечной ветви LLAC](cp6-radix10-butterfly.ru.md)
- [Суммирование одиннадцати пар в ветви LLAC](cp6-radix11-butterfly.ru.md)
- [110-точечное преобразование LLAC и порядок выходов](cp6-r110-joined-transform.ru.md)
- [Повороты LLAC и ортонормированное косинусное преобразование IV типа](cp6-generated-rotation-replay.ru.md)
- [Порядок перекрытия LLAC с синтетическими весами](cp6-window-history-composition.ru.md)
- [LLAC: две плоскости выхода и итоговая упаковка отсчётов](cp6-llac-pcm-output-replay.ru.md)
- [Потребители числовых таблиц LLAC](cp6-numeric-tables.ru.md)
- [Состояние и коэффициенты синтеза LLAC](cp6-synthesis-state.ru.md)
- [Арифметика LLAC после преобразования](cp6-post-transform-math.ru.md)
- [LLAC: проверка соседних отсчётов спектра и отложенная запись](cp6-spectral-neighborhood-fill.ru.md)
- [LLAC: заполнение спектра и последующее усиление](cp6-spectral-fill-gain-join.ru.md)
- [Спектральное масштабирование LLAC](cp6-spectral-scale-reconstruction.ru.md)
- [Локальная подготовка отсчётов LLAC](cp6-local-sample-staging.ru.md)
- [Интерполяция показательной функции огибающей на CP6](cp6-envelope-exponent-interpolation.ru.md)
- [Огибающая LLAC: коэффициенты синуса со знаком и слитные суммы](cp6-envelope-trig-basis.ru.md)
- [LLAC: 16 узлов огибающей и обратное косинусное преобразование](cp6-envelope-knot-cosine-composition.ru.md)
- [LLAC: от узлов огибающей к линейному усилению](cp6-envelope-knot-to-linear-gain.ru.md)
- [Данные штатного DSP LHDC v5](cp8-data-map.ru.md)
- [Штатные ядра DSP LHDC v5](cp8-dsp-code.ru.md)
- [Расчёт и округление поворотных множителей LHDC v5](cp8-generated-twiddles.ru.md)
- [Данные и операции LHDC v5 с фиксированной точкой](cp8-fixed-point-detail.ru.md)
- [LHDC v5: подготовка показателя и расчёт усиления](cp8-conditioned-exponential-gain.ru.md)
- [LHDC v5: адаптивный шаг группы до сглаживания](cp8-group-step-recurrence.ru.md)
- [Преобразование выходных данных LHDC v5](cp8-local-audio-math.ru.md)
- [Заполнение пропусков в спектре LHDC v5](cp8-spectral-zero-run-fill.ru.md)
- [LHDC v5: спектральное умножение Q20 и остаток блока](cp8-spectral-q20-products.ru.md)
- [Коэффициенты окна синтеза на CP8](cp8-window-coefficient-quantization.ru.md)
- [Вращения и повторное использование буферов синтеза LHDC v5](cp8-synthesis-rotations.ru.md)
- [Перекрытие блоков в LHDC v5](cp8-overlap-reconstruction.ru.md)
- [Вторая локальная ветка перекрытия LHDC v5](cp8-synthesis-overlap-alternative.ru.md)
- [Масштабирование пяти входов и округление в LHDC v5](cp8-radix5-input-normalization.ru.md)
- [Симметричные выходы этапа по основанию 5 в LHDC v5](cp8-radix5-symmetric-outputs.ru.md)
- [Объединение трёх групп и знаковые сдвиги в LHDC v5](cp8-radix3-combination.ru.md)
- [Последние этапы БПФ по основанию 4 в LHDC v5](cp8-radix4-final-combination.ru.md)
- [Сверка LHDC v5 с прямым 240-точечным преобразованием](cp8-r240-numeric-check.ru.md)
- [Преобразование LHDC v5 с восстановленными коэффициентами](cp8-r240-twiddle-replay.ru.md)
- [Объединения по три в LHDC v5 при длине 120 и 480](cp8-three-way-merges.ru.md)
- [Попарное объединение в LHDC v5 при длине 120 и 480](cp8-radix2-combination.ru.md)
- [Объединения по четыре в LHDC v5 при длине 120 и 480](cp8-outer-radix4-merges.ru.md)
- [LHDC v5: полная сверка трёх размеров преобразования](cp8-joined-transforms.ru.md)
- [Подготовка преобразования LHDC v5: множители и длины](cp8-transform-factor-cursors.ru.md)
- [Синтез LHDC v5 и косинусное преобразование IV типа](cp8-real-synthesis-dct.ru.md)
- [Обратное преобразование и перекрытие двух блоков LHDC v5](cp8-imdct-overlap.ru.md)
- [LHDC v5: квантованный выход и исходная история перекрытия](cp8-quantized-overlap-replay.ru.md)
- [LHDC v5: представление выходных данных и порядок каналов](cp8-pcm-output-layout.ru.md)
- [LHDC v5: от квантованных слов к каналам PCM](cp8-quantized-pcm-lane-join.ru.md)
- [LHDC v5: раздельная история перекрытия каналов](cp8-overlap-lane-history.ru.md)
- [LHDC v5: подготовка промежуточного буфера PCM](cp8-pcm-staging-prefill.ru.md)

**Эквалайзер, усиление и пространственный звук**

- [Пространственная обработка PCM](spatial-audio.ru.md)
- [Обработка тихого сигнала](quiet-routing.ru.md)

**Звонки, обработка речи и CP0**

- [Связи формирования луча и шумоподавления на CP0](cp0-voice-route-rows.ru.md)
- [Вектор фаз формирования луча на CP0](cp0-beamformer-phase-vector.ru.md)
- [Комплексные веса и выход формирования луча на CP0](cp0-beamformer-complex-output.ru.md)
- [Замена выходов и дополнение спектра на CP0](cp0-beamformer-output-routing.ru.md)
- [Сглаживание мощности и выбор альтернативного спектра на CP0](cp0-beamformer-alternate-selection.ru.md)
- [Формирователь луча CP0: 32 ненулевых веса](cp0-beamformer-control-taper.ru.md)
- [Передача речевого блока и порядок обработки на CP0](cp0-voice-frame-dispatch.ru.md)
- [Речь на CP0: метки входов, длина кадра и размер преобразования](cp0-voice-init-geometry.ru.md)
- [Речевые модули CP0: объекты и привязка обработчиков](cp0-voice-module-construction.ru.md)
- [Постфильтр CP0: 16 запросов рабочей памяти](cp0-postfilter-workspace-layout.ru.md)
- [Речь: два применения одного показателя степени блока](cp0-voice-block-exponent-join.ru.md)
- [Опорный спектр и выбор остатка на CP0](cp0-cross-spectrum-cancellation.ru.md)
- [Эхоподавление на CP0: повторное использование оценок](cp0-lec-two-frame-cancellation.ru.md)
- [Код модулей слота CP 0](cp0-code.ru.md)
- [Порядок запуска слоёв CP0 и перенос истории](cp0-layer-run-state.ru.md)
- [Границы данных модели CP](cp-model-map.ru.md)
- [Библиотечные участки слота CP 0](cp0-tail.ru.md)
- [Аудиофункции базового оверлея CP](cp0-audio-utilities.ru.md)
- [БПФ на CP0: настройка, упаковка и масштабирование](cp0-audio-transform.ru.md)
- [Вещественное БПФ на CP0: зеркальные пары и крайние частоты](cp0-real-fft-mirror-fold.ru.md)
- [БПФ на CP0: перестановка комплексных пар](cp0-fft-pair-permutation.ru.md)
- [БПФ на CP0: первый комплексный этап по основанию 4](cp0-fft-first-radix4-stage.ru.md)
- [БПФ на CP0: этапы с разным шагом и слитные операции поворота](cp0-fft-strided-radix4-stage.ru.md)
- [БПФ на CP0: проверка прямого и обратного преобразований](cp0-real-fft-forward-inverse.ru.md)
- [БПФ на CP0: вычисление коэффициентов по алгоритму прошивки](cp0-fft-stock-coefficient-generation.ru.md)
- [Речь на CP0: проверка двух последовательных окон](cp0-voice-stft-two-hop-replay.ru.md)
- [Вычисления голосового DSP на CP0](cp0-voice-nominal-math.ru.md)
- [Среднеквадратичные значения и отношения в четырёх полосах CP0](cp0-ratio-smoothing.ru.md)
- [Настройка речи на CP0: пересчёт коэффициентов усиления и мощности](cp0-voice-setup-scalar-maps.ru.md)
- [Постфильтр CP0: модули опорного спектра и входы полос](cp0-postfilter-reference-band-input.ru.md)
- [Постфильтр CP0: повторное использование буфера для расчёта мощности](cp0-postfilter-fused-power-workspace.ru.md)
- [Интерполяция усиления по частотным отсчётам CP0](cp0-band-gain-interpolation.ru.md)
- [Локальное восстановление PCM на CP0](cp0-local-audio-math.ru.md)
- [Литералы голосовых фильтров CP0](cp0-voice-filter-literals.ru.md)
- [Спектральные операции голосового CP0](cp0-voice-bin-kernels.ru.md)
- [Объединение голоса на CP0: два отношения и управление фазой](cp0-voice-fusion-history-control.ru.md)
- [Постфильтр CP0: сглаживание 40 спектральных групп](cp0-postfilter-run-smoothing.ru.md)
- [Постфильтр CP0: расчёт усиления для двух групп спектра](cp0-postfilter-run-gain-curves.ru.md)
- [Комплексная постфильтрация на CP0](cp0-complex-audio-gain.ru.md)
- [Скалярный выход и необязательное восстановление фазы на CP0](cp0-complex-phase-restoration.ru.md)
- [Логарифмы модулей и порядок источников CP0](cp0-voice-log-magnitude.ru.md)
- [Обновление голосовых статистик CP0](cp0-voice-statistic-update.ru.md)
- [Усреднение и округление при запуске CP0](cp0-anf-startup-average.ru.md)
- [Адаптация двух оценок уровня на CP0](cp0-anf-dual-level-adaptation.ru.md)
- [Порог выбора между двумя сравнениями уровней на CP0](cp0-anf-level-comparison.ru.md)
- [Последовательные решения и сброс уровней на CP0](cp0-anf-decision-streaks.ru.md)
- [Локальная арифметика анализа голоса на CP0](cp0-voice-analysis-arithmetic.ru.md)
- [Спектральные средние и восстановление сигнала на CP0](cp0-local-spectral-reduction.ru.md)
- [Спектральная статистика CP0 и условие сброса](cp0-spectral-normalization.ru.md)
- [Арифметика сигмоиды и tanh с выходом int16 на CP0](cp0-quantized-activation.ru.md)
- [Группы PReLU и знаковое квантование на CP0](cp0-prelu-quantization.ru.md)
- [Масштабирование и преобразование QCVT на CP0](cp0-qcvt-conversion.ru.md)
- [Вызовы функций активации и возвращаемые значения CP0](cp0-activation-dispatch.ru.md)

**Голосовой DSP: 18 операторов в прошивке**

- [Общий конструктор CONV1 и DCNN1_X](cp0-conv1-operator.ru.md)
- [GRU: последовательность обновления вентилей и состояния](cp0-gru-operator.ru.md)
- [RESHAPE и VMUL в слоте 0](cp0-reshape-vmul.ru.md)

</details>

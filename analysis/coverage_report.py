#!/usr/bin/env python3
"""Render the published per-region snapshot from the unpacked byte index."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path

from byte_index import UNPACKED_CLASSES, index
from map_firmware import DIGEST

LABELS = {
    "en": {
        "title": "Unpacked firmware coverage by region",
        "navigation": "English | [Русский](coverage-report.ru.md) · [Byte evidence](byte-evidence.md) · [Firmware map](firmware-map.md)",
        "intro": "Generated for stock 1.1.0.90. Rows are ordered by unclassified bytes, then by file offset. A Thumb candidate is not a verified function. For an opaque span, its bounds are known but its internal layout is not.",
        "regen": "Regenerate: `python3 -B analysis/coverage_report.py unpacked.bin --lang en`.",
        "tail": "The last main region starts with the NUL-terminated ASCII build record at `0x2444c8..0x244630`. The tail after that terminator is not classified by recognizing the build text.",
        "headers": ("Physical region", "File range", "Documented data", "Bounded opaque", "Thumb candidate", "Conflict", "Unclassified", "Total"),
        "largest": "Largest individual unclassified ranges",
        "largest_headers": ("Physical region", "File range", "Bytes"),
        "total": "Total",
    },
    "ru": {
        "title": "Покрытие распакованной прошивки по областям",
        "navigation": "[English](coverage-report.md) | Русский · [Указатель по байтам](byte-evidence.ru.md) · [Карта прошивки](firmware-map.ru.md)",
        "intro": "Отчёт для стоковой 1.1.0.90. Строки отсортированы по числу неразмеченных байтов, затем по файловому смещению. Кандидат Thumb не равен проверенной функции. У ограниченного непрозрачного блока известны границы, но не внутренняя разметка.",
        "regen": "Пересчёт: `python3 -B analysis/coverage_report.py unpacked.bin --lang ru`.",
        "tail": "Последняя область MCU начинается с текстовой записи сборки ASCII с нулевым терминатором по `0x2444c8..0x244630`. Наличие этой записи не классифицирует хвост после терминатора.",
        "headers": ("Физическая область", "Смещения в файле", "Документированные данные", "Непрозрачный блок", "Кандидат Thumb", "Конфликт", "Не размечено", "Всего"),
        "largest": "Крупнейшие отдельные неразмеченные диапазоны",
        "largest_headers": ("Физическая область", "Смещения в файле", "Байты"),
        "total": "Итого",
    },
}


def render(rows, lang):
    labels = LABELS[lang]
    lines = [f"# {labels['title']}", "", labels["navigation"], "",
             labels["intro"], "", labels["regen"], "", labels["tail"], ""]

    def row(*cells):
        lines.append("| " + " | ".join(map(str, cells)) + " |")

    def interval(a, b):
        return f"`0x{a:06x}..0x{b:06x}`"

    bounds = {}
    counts = {}
    total = Counter()
    unknown = []
    for a, b, n, region, _, kind, _, _ in rows:
        bounds.setdefault(region, [a, b])[1] = b
        counts.setdefault(region, Counter())[kind] += n
        total[kind] += n
        if kind == "unclassified":
            unknown.append((n, a, b, region))

    row(*labels["headers"])
    row("---", "---", *(["---:"] * 6))
    for region in sorted(counts, key=lambda n: (-counts[n]["unclassified"], bounds[n][0])):
        n = counts[region]
        row(region, interval(*bounds[region]), *(n[k] for k in UNPACKED_CLASSES), sum(n.values()))
    row(labels["total"], "", *(total[k] for k in UNPACKED_CLASSES), sum(total.values()))

    lines.extend(["", "## " + labels["largest"], ""])
    row(*labels["largest_headers"])
    row("---", "---", "---:")
    for n, a, b, region in sorted(unknown, key=lambda x: (-x[0], x[1]))[:12]:
        row(region, interval(a, b), n)
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unpacked", type=Path)
    parser.add_argument("--lang", choices=("en", "ru"), default="en")
    args = parser.parse_args()
    d = args.unpacked.read_bytes()
    if sha256(d).hexdigest() != DIGEST:
        parser.error("unrecognized unpacked image SHA-256")
    print(render(index(d), args.lang), end="")


if __name__ == "__main__":
    main()

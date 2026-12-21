"""Детерминированные SVG. Отдельная шкала с нулём для каждого показателя."""
from __future__ import annotations

import math
from html import escape

from .series import LABELS, SCHEMES, unit

COLORS = {"star": "#006f70", "ring": "#5947ae"}
INK, DIM, GRID = "#152e42", "#4b6477", "#dce6ec"


def fmt(x, digits=2):
    if x == "":
        return "—"
    return f"{x:.{digits}f}".replace(".", ",")


def label(x, y, text, size=15, color=INK, anchor="start", bold=False):
    return (f'<text x="{x:.2f}" y="{y:.2f}" fill="{color}" font-size="{size}" '
            f'font-weight="{700 if bold else 400}" text-anchor="{anchor}">{escape(text)}</text>')


def axis(x, y, x2, y2, color=GRID):
    return (f'<line x1="{x:.2f}" y1="{y:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" '
            f'stroke="{color}" stroke-width="1"/>')


def box(x, y, width, height, color):
    return (f'<rect x="{x:.2f}" y="{y:.2f}" width="{width:.2f}" height="{height}" '
            f'rx="2" fill="{color}"/>')


def start(height, title, caption):
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{height}" '
           f'viewBox="0 0 860 {height}" role="img" font-family="DejaVu Sans, Arial, sans-serif">',
           f'<title>{escape(title)}</title><desc>{escape(caption)}</desc>',
           box(0, 0, 860, height, "white"), label(20, 32, title, 19, bold=True),
           label(20, 57, caption, 13, DIM)]
    for i, (scheme, name) in enumerate(zip(SCHEMES, ("Звезда", "Кольцо"))):
        x = 617 + i * 112
        svg.extend([box(x, 20, 15, 13, COLORS[scheme]),
                    label(x+22, 32, name, 15, COLORS[scheme], bold=True)])
    return svg


def nice_top(maximum):
    if not maximum:
        return 1
    step = 10 ** math.floor(math.log10(maximum))
    return math.ceil(maximum / step * 2) * step / 2


def paired(a, key):
    """Два столбца для каждого повтора, значения подписаны даже при нулевой длине."""
    rows = list(zip(*(a.values(key, scheme) for scheme in SCHEMES)))
    top = nice_top(max(max(r) for r in rows))
    bottom = 93 + 63 * len(rows)
    legend = "Разность справа равна ring − star"
    if key in ("lookup_ms", "warm_message_ms", "rpc_count", "iterations"):
        legend = "Медианы внутри каждого запуска. " + legend
    elif key == "success_pct":
        legend += " в процентных пунктах"
    title = f"{LABELS[key]}, {unit(key)}"
    svg = start(bottom+42, title, legend + ".")
    for t in range(5):
        x = 106+133*t
        svg.extend([axis(x, 85, x, bottom), label(x, bottom+24,
                    f"{top*t/4:.5g}".replace(".", ","), 13, DIM, "middle")])
    svg.append(label(830, 85, "ring − star", 13, DIM, "end"))
    for j, pair in enumerate(rows):
        y = 93 + 63*j
        svg.append(label(20, y+28, f"Пара {j+1}", 14, DIM))
        for index, value in enumerate(pair):
            width = 532*value/top
            line = y + index*22 + 4
            c = COLORS[SCHEMES[index]]
            svg.extend([box(106, line, width, 15, c),
                        label(114+width, line+13, fmt(value), 14, c, bold=True)])
        delta = round(pair[1]-pair[0], 9)
        signed = fmt(delta, 3) if abs(delta) >= 0.0005 or delta == 0 else "≈ 0"
        if delta >= .0005:
            signed = "+" + signed
        svg.extend([label(830, y+28, signed, 15, INK, "end", True),
                    axis(20, y+56, 838, y+56)])
    return "\n".join(svg + ["</svg>\n"])


def distribution(a, key):
    """Эмпирическая доля результатов с задержкой не выше x, от 0 до 100%."""
    series = a.samples[key]
    maximum = max(max(row) for row in series.values())
    top = nice_top(maximum)
    count = len(series["star"])
    svg = start(410, f"{LABELS[key]} · распределение",
                f"Доля операций, завершившихся за указанное время. По {count} на схему.")
    for i in range(6):
        x = 78 + i * 149
        svg.extend([axis(x, 89, x, 342), label(x, 366, f"{top*i/5:.5g}".replace(".", ","),
                                              13, DIM, "middle")])
    for i in (0, 25, 50, 75, 95, 100):
        y = 342 - 2.53*i
        svg.extend([axis(78, y, 823, y, "#a9bccb" if i in (95, 50) else GRID),
                    label(66, y+4, str(i)+"%", 12, DIM, "end")])
    for s, values in series.items():
        path = ["M78 342"]
        for i, v in enumerate(sorted(values), 1):
            path.append(f"H{78+745*v/top:.3f} V{342-253*i/len(values):.3f}")
        path.append("H823")
        svg.append(f'<path d="{" ".join(path)}" fill="none" stroke="{COLORS[s]}" '
                   'stroke-width="2.6" stroke-linejoin="round" opacity="0.88"/>')
    svg.append(label(450, 395, "Время, мс", 14, DIM, "middle"))
    return "\n".join(svg + ["</svg>\n"])


def generate(a):
    files = {f"charts/{key}.svg": paired(a, key) for key in LABELS}
    for key in ("lookup_ms", "warm_message_ms"):
        files[f"charts/{key}_cdf.svg"] = distribution(a, key)
    return files

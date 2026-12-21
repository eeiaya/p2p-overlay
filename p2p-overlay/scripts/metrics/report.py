"""Один набор чисел и выводов для браузера и пояснительной записки."""
from __future__ import annotations

from html import escape

from .charts import fmt
from .series import LABELS, SCHEMES, unit

NAMES = {"star": "Звезда", "ring": "Кольцо"}
TITLE = "Как схема подключения влияет на работу P2P-сети"


def counts(a, key):
    d = a.paired[key]
    return (f"В {d['star_lower']} из {a.n} пар время меньше у звезды, "
            f"в {d['ring_lower']} у кольца. Совпадений — {d['equal']}. "
            f"Медиана парных разностей равна {fmt(d['median_delta'], 3)} мс.")


def findings(a):
    p, c, m = a.p, a.cfg, a.meta
    n = len(a.runs)
    common = sum(row["common"] for row in a.overlap)
    controls = a.count("star", "lookup_ms")
    hits = sum(int(row["success"]) for row in a.lookup_rows)
    slower = sum(t["first_message_ms"] > t["warm_message_ms"] for t in a.runs)
    example = max(a.routes, key=lambda r: r["recovery_ms"])
    slow = max(a.runs, key=lambda r: r["convergence_ms"])

    def values(k, point="median"):
        return " и ".join(fmt(a.summary[k][s][point]) for s in SCHEMES)

    def span(s):
        obs = a.values("observers", s)
        return str(min(obs)) if min(obs) == max(obs) else f"от {min(obs)} до {max(obs)}"

    changed = [LABELS[k].lower() for k in ("convergence_ms", "lookup_ms", "warm_message_ms",
               "recovery_ms") if a.paired[k]["ring_lower"] and a.paired[k]["star_lower"]]
    result = ("Показатели, по которым преимущество переходило от одной схемы к другой, — "
              + ", ".join(changed) + ".") if changed else (
              "По четырём основным задержкам направление разности в парах не менялось.")
    return {
        "Условия сравнения": [
            f"В {a.n} парах холодных запусков менялись только начальные контакты. "
            f"В звезде все остальные узлы обращались к n00. В кольце каждый знал своего "
            f"предшественника. IP-связность оставалась общей для всех {c['nodes']} процессов. "
            f"Внутри пары совпадали NodeID и план проверки сходимости. В следующей паре "
            f"ключи создавались заново. Порядок запуска схем чередовался.",
            f"{m['platform']}, Python {m['python']}, {m['underlay']}, без netem. "
            f"Размер корзины k = {p['k_bucket_size']}, ALPHA = {p['alpha']}, R = {p['replication_factor']}. "
            f"В туннеле {p['relay_count']} ретранслятора. В тексте сначала указана звезда, затем кольцо. "
            "Разности вычислены для каждой пары как ring − star. Отрицательная разность времени "
            "означает, что кольцо быстрее."
        ],
        "Начальные контакты и сходимость": [
            "Общий узел входа мог ускорить обмен адресами, но одновременные подключения "
            "к нему могли создать очередь. Измерение включает запуск процессов, подключение "
            "и два последовательных раунда с успехом не ниже 95 % в каждом. Размах числа "
            f"контактов за окно от {fmt(c['window'])} с ограничен 10 % от начального значения.",
            f"Медианы сходимости составили {values('convergence_ms')} мс. "
            f"{counts(a, 'convergence_ms')} Самый долгий старт занял "
            f"{fmt(slow['convergence_ms'])} мс ({slow['scheme']}, пара {slow['run']}). "
            "Отделить время запуска интерпретаторов от влияния схемы по этому интервалу нельзя."
        ],
        "Поиск в DHT": [
            f"Цель отсутствовала у инициатора. Успешны {hits} из {len(a.lookup_rows)} "
            f"контрольных поисков. Медианы времени равны {values('lookup_ms')} мс, "
            f"p95 — {values('lookup_ms', 'p95')} мс. {counts(a, 'lookup_ms')}",
            f"Из {controls} запросов на схему совпали {common} пар «инициатор и цель» "
            "внутри соответствующих повторов. По мере пополнения таблиц уже известные цели "
            "исключались. Поэтому на результат влияет и состав запросов.",
            f"В одной итерации параллельно выполняется до {p['alpha']} RPC. Следующая итерация "
            "зависит от ответов предыдущей. Дополнительный раунд может повысить задержку "
            "даже при близком числе RPC. Разбивка по глубине поиска приведена в таблице."
        ],
        "Построение пути и доставка": [
            f"Медианы построения туннеля равны {values('tunnel_build_ms')} мс. "
            f"После установки защищённой сессии первое сообщение получило APP_ACK за "
            f"{values('first_message_ms')} мс по медиане. Для следующих {c['warm_messages']} "
            f"сообщений каждого запуска медианы по всем отправкам равны "
            f"{values('warm_message_ms')} мс, p95 — {values('warm_message_ms', 'p95')} мс.",
            f"В {slower} из {n} запусков первая доставка заняла больше времени, чем медиана "
            "последующих доставок в той же сессии. Рукопожатие уже завершилось до первой отправки. "
            "На время подтверждения могут влиять обработка сообщения и запись в историю. "
            "Измеряется полный путь до ответа, включая обратную передачу."
        ],
        "Два способа обнаружить отказ": [
            f"Перед остановкой n00 его знали {span('star')} узлов в звезде и {span('ring')} "
            f"в кольце. Медианы до удаления контакта последним наблюдателем равны "
            f"{values('seed_detection_ms')} мс. На максимум влияют число наблюдателей и фаза "
            f"их проверок с интервалом {fmt(p['probe_interval'])} с. Чтение после отключения "
            f"одного из хранителей заняло по медиане {values('holder_read_ms')} мс.",
            f"После остановки ретранслятора доставка по другому пути подтверждена "
            f"в {len(a.routes)} из {n} запусков. Медианы восстановления — {values('recovery_ms')} мс. "
            f"{counts(a, 'recovery_ms')} Немедленная отправка позволяет обнаружить разрыв "
            "до плановой проверки. Время включает остановку, смену пути, сквозной TLS и ответ.",
            f"Дольше всего доставка восстанавливалась в схеме {example['scheme']}, пара "
            f"{example['run']}. Исходный путь {example['original']}. После остановки "
            f"{example['stopped']} сообщение прошло через {example['restored']}. "
            f"APP_ACK получен через {fmt(example['recovery_ms'])} мс."
        ],
        "Вывод и ограничения": [
            f"{result} Обе схемы обеспечили поиск и доставку в завершённых опытах. "
            "Схема входа задаёт начальные контакты. Дальше маршрут определяется содержимым "
            "корзин и доступностью узлов.",
            f"На схему приходится {a.n} независимых запусков. Повторные запросы и сообщения "
            "одного запуска зависят друг от друга. Проверка останавливает серию при срыве "
            "обязательного сценария, поэтому доля успехов характеризует только принятые опыты. "
            "На одном компьютере процессы делят ресурсы. Для выводов о сети с потерями, "
            "географических задержках или другом числе узлов нужны отдельные измерения."
        ]
    }


def tables(a):
    stats, pairs = [], []
    for k, name in LABELS.items():
        for s in SCHEMES:
            row = a.summary[k][s]
            stats.append([name + ", " + unit(k), NAMES[s], str(row["n"])] +
                         [fmt(row[prop], 3) for prop in ("minimum", "maximum", "median", "mean", "p95")])
        d = a.paired[k]
        pairs.append([name + ", " + ("п.п." if k == "success_pct" else unit(k))] +
                     [fmt(d[prop], 3) for prop in ("min_delta", "median_delta", "max_delta")] +
                     [str(d[prop]) for prop in ("star_lower", "equal", "ring_lower")])
    return [
        ("Распределение измерений",
         "Для поисков и сообщений n обозначает число операций. Для доли успехов n равно числу "
         "запусков. Прочерк означает, что при n < 20 процентиль не рассчитывался. "
         "Для p95 выбрано наблюдение с рангом ⌈0,95 × n⌉ в порядке возрастания.",
         ["Показатель", "Схема", "n", "Мин.", "Макс.", "Медиана", "Среднее", "p95"], stats),
        ("Разности внутри пар",
         "Для серии операций сравниваются медианы каждого запуска. Для успешности используются "
         "проценты. Последние три столбца показывают, сколько раз значение было меньше "
         "у звезды, совпало или было меньше у кольца.",
         ["Показатель", "Мин. Δ", "Медиана Δ", "Макс. Δ", "Звезда меньше", "Равно", "Кольцо меньше"], pairs),
        ("Время поиска по числу итераций", "Длительность и количество RPC приведены по медиане.",
         ["Схема", "Итерации", "n", "RPC", "Время, мс"],
         [[NAMES[r["scheme"]], str(r["iterations"]), str(r["n"]),
           fmt(r["median_rpc"], 1), fmt(r["median_ms"], 3)] for r in a.depth])
    ]


STYLE = """
*{box-sizing:border-box} body{margin:0;background:#f3f6f7;color:#152e42;font:17px/1.6 system-ui,sans-serif}
main{max-width:1100px;margin:auto;padding:32px 5% 72px} h1,h2,summary{line-height:1.2}
h1{font-size:clamp(28px,5vw,47px);max-width:820px} h2{margin:1.5em 0 .45em}
header{border-top:5px solid #006f70;padding-top:1em} p{max-width:80ch}
small,caption{color:#486276} nav{display:flex;gap:24px;flex-wrap:wrap}
a{color:#006f70;text-underline-offset:4px} summary{padding:16px;cursor:pointer;font-weight:bold}
details{margin:.5em 0;background:white;border:1px solid #dae4e7;border-radius:8px}
details[open] summary{color:#006f70} svg{display:block;width:100%;height:auto;min-width:640px}
.scroll{overflow-x:auto} table{width:100%;font-size:14px;border-collapse:collapse}
th,td{font-variant-numeric:tabular-nums;padding:.55em;text-align:right;white-space:nowrap}
th{background:#19364a;color:white} tr{background:white;border-bottom:1px solid #e0e8ed}
tr:nth-child(even){background:#e8eff3} th:first-child,td:first-child{text-align:left}
.star{color:#006f70}.ring{color:#5947ae} b{font-weight:700}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(182px,1fr));gap:10px;margin:26px 0}
.kpis div{padding:14px;background:white;border-top:2px solid #c0d3d8}
.kpis span{display:block;font-size:21px;font-variant-numeric:tabular-nums}
footer{overflow-wrap:anywhere;border-top:1px solid #c0d3d8;margin-top:3em;padding-top:1em}
@media print{body{background:white;font-size:10pt}main{padding:0}nav{display:none}
table{font-size:8pt}td,th{padding:.32em}h2{break-after:avoid}tr,details{break-inside:avoid}
.scroll{overflow:visible}svg{min-width:0}details:not([open]){display:none}}
"""


def render(a, charts):
    meta = a.meta
    note = (f"Этап 7 · {meta['start_utc'][:10]} UTC · {len(a.runs)} запусков · "
            f"{len(a.lookup_rows)} поисков · {a.verification['warm_messages']} сообщений в активной сессии")
    md = ["# " + TITLE, note]
    html = ['<!doctype html><html lang="ru"><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f'<title>{TITLE}</title><style>{STYLE}</style><body><main>',
            f'<header><small>{escape(note)}</small><h1>{TITLE}</h1></header>',
            '<nav><a href="#analysis">Анализ</a><a href="#charts">Графики</a>'
            '<a href="#stats">Таблицы</a></nav>',
            '<p>Медианы в миллисекундах · <b class="star">Звезда</b> / <b class="ring">Кольцо</b></p>',
            '<div class="kpis">']
    for k, title in [("convergence_ms", "Сходимость"), ("lookup_ms", "Поиск"),
                     ("warm_message_ms", "Доставка"), ("recovery_ms", "Восстановление")]:
        nums = " / ".join(f'<b class="{s}">{fmt(a.med(s, k))}</b>' for s in SCHEMES)
        html.append(f"<div><small>{title}</small><span>{nums}</span></div>")
    html.append('</div><section id="analysis">')
    for title, paragraphs in findings(a).items():
        md.extend(["## " + title, *paragraphs])
        html.append(f"<h2>{escape(title)}</h2>")
        html.extend(f"<p>{escape(p)}</p>" for p in paragraphs)
    html.append('</section><section id="charts"><h2>Графики по измерениям</h2>'
                '<p>Выберите показатель, чтобы развернуть или свернуть график.</p>')
    md.append("## Графики по измерениям")
    for path, svg in charts.items():
        key = path.split("/")[-1].split(".")[0]
        title = LABELS[key.removesuffix("_cdf")]
        if key.endswith("_cdf"):
            title += " · доля операций за указанное время"
        main = key in ("convergence_ms", "lookup_ms", "warm_message_ms_cdf", "recovery_ms")
        md.append(("!" if main else "") + f"[{title}]({path})")
        auto = " open" if key == "convergence_ms" else ""
        html.append(f'<details{auto}><summary>{escape(title)}</summary>'
                    f'<div class="scroll">{svg}</div></details>')
    html.append('</section><section id="stats">')
    for title, description, headers, rows in tables(a):
        grid = [" | ".join(r) for r in [headers, ["---"]*len(headers), *rows]]
        md.extend(["## " + title, description, "\n".join("| " + r + " |" for r in grid)])
        html.extend([f'<h2>{title}</h2><p>{escape(description)}</p><div class="scroll"><table>',
                     '<thead><tr>' + ''.join(f'<th>{escape(h)}</th>' for h in headers) +
                     '</tr></thead><tbody>'])
        for row in rows:
            html.append("<tr>" + "".join(f"<td>{escape(v)}</td>" for v in row) + "</tr>")
        html.append("</tbody></table></div>")
    provenance = (f"Начало серии {meta['start_utc']}. Таймер {meta['time_base']}. "
                  f"SHA-256 версии кода при сборе {meta['code_sha256']}.")
    md.extend([provenance, "[Исходные данные](source/) · [Статистика](statistics.csv) · "
               "[Попарные наблюдения](pairs.csv) · [Маршруты](routes.csv)"])
    html.append(f'</section><footer><small>{escape(provenance)}</small></footer></main></body></html>')
    return {"analysis.md": "\n\n".join(md) + "\n", "stage7.html": "\n".join(html) + "\n"}

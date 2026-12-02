package expert

import (
	"fmt"
	"html/template"
	"strings"
	"time"
)

// Оформление бизнес-отчётов. Документ отчёта сохраняется как самостоятельный HTML
// (стили встроены, внешних ресурсов нет: модуль работает в закрытом контуре и
// документ должен открываться и печататься без сервиса). Страницы списка отчётов
// и результатов анализаторов используют общий стиль интерфейса эксперта.

func msk() *time.Location {
	if l, err := time.LoadLocation("Europe/Moscow"); err == nil {
		return l
	}
	return time.FixedZone("MSK", 3*3600)
}

var reportFuncs = template.FuncMap{
	"pct": func(a, b int) string {
		if b <= 0 {
			return "—"
		}
		return strings.Replace(fmt.Sprintf("%.1f %%", float64(a)*100/float64(b)), ".", ",", 1)
	},
	"width": func(a, b int) string {
		if b <= 0 || a <= 0 {
			return "0"
		}
		return fmt.Sprintf("%.2f", float64(a)*100/float64(b))
	},
	"sum": func(xs ...int) int {
		t := 0
		for _, x := range xs {
			t += x
		}
		return t
	},
	"dt": func(v any) string {
		switch t := v.(type) {
		case time.Time:
			return t.In(msk()).Format("02.01.2006 15:04")
		case *time.Time:
			if t == nil {
				return ""
			}
			return t.In(msk()).Format("02.01.2006")
		}
		return fmt.Sprint(v)
	},
	"short": func(s string) string {
		if len(s) > 8 {
			return s[:8]
		}
		return s
	},
	"statusRu": func(s string) string {
		switch s {
		case "COMPLETED":
			return "завершён"
		case "PARTIAL":
			return "частично"
		case "FAILED":
			return "ошибка"
		case "RUNNING":
			return "выполняется"
		case "PENDING":
			return "в очереди"
		}
		return s
	},
	"lower": strings.ToLower,
}

const reportCSS = `
:root{--text:#1c2430;--muted:#66707d;--line:#e2e6eb;--bg:#f6f7f9;--panel:#fff;--accent:#2856c7;--accent-weak:#e8eefc;
--ok:#1e7a46;--ok-weak:#e3f4ea;--bad:#b42318;--bad-weak:#fde8e6;--warn:#9a5b00;--warn-weak:#fff2db;--grey:#9aa4b1}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
.doc{max-width:1000px;margin:24px auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.hero{padding:28px 32px 22px;background:linear-gradient(135deg,#1f3f8f,#2856c7);color:#fff}
.hero h1{margin:0 0 6px;font-size:24px;font-weight:600}.hero .meta{display:flex;flex-wrap:wrap;gap:6px 28px;font-size:13px;opacity:.92}
.hero .meta b{font-weight:600}.body{padding:24px 32px 28px}
h2{font-size:16px;margin:26px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}h2:first-child{margin-top:0}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.kpi{border:1px solid var(--line);border-radius:8px;padding:12px 14px}.kpi b{display:block;font-size:24px;line-height:1.2}
.kpi span{color:var(--muted);font-size:12.5px}.kpi .sub{display:block;margin-top:4px;font-size:12px;color:var(--muted)}
.stack{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--line);margin:8px 0 10px}
.stack i{display:block;height:100%}.c-true{background:var(--bad)}.c-false{background:var(--ok)}.c-wont{background:var(--warn)}
.c-unsure{background:#7c5cc4}.c-none{background:var(--grey)}.c-ok{background:var(--ok)}.c-fail{background:var(--bad)}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:12.5px}.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:10px;height:10px;border-radius:2px;display:inline-block}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);font-size:13px;vertical-align:middle}
th{color:var(--muted);font-weight:500;font-size:12px}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.bar{display:inline-block;width:140px;height:6px;border-radius:3px;background:var(--line);overflow:hidden;vertical-align:middle;margin-right:8px}
.bar span{display:block;height:100%;background:var(--ok)}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px}.p-completed{background:var(--ok-weak);color:var(--ok)}
.p-partial{background:var(--warn-weak);color:var(--warn)}.p-failed{background:var(--bad-weak);color:var(--bad)}
.chips{display:flex;flex-wrap:wrap;gap:6px}.chip{font:12px ui-monospace,Menlo,Consolas,monospace;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:2px 8px}
.note{color:var(--muted);font-size:12.5px;margin:6px 0 0}.foot{padding:14px 32px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
code{font:12px ui-monospace,Menlo,Consolas,monospace}
@media (max-width:760px){.kpis{grid-template-columns:repeat(2,1fr)}.hero,.body,.foot{padding-left:16px;padding-right:16px}}
@media print{body{background:#fff}.doc{border:0;margin:0;max-width:none}.hero{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.stack i,.bar span,.legend i,.pill{-webkit-print-color-adjust:exact;print-color-adjust:exact}h2{break-after:avoid}tr{break-inside:avoid}}
`

var businessTemplate = template.Must(template.New("report").Funcs(reportFuncs).Parse(`<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Отчёт мониторинга защищённости</title><style>` + reportCSS + `</style></head><body>
<div class="doc">
<header class="hero"><h1>Отчёт мониторинга защищённости кодовой базы</h1>
<div class="meta"><span>Проект: <b>{{if .RepoURL}}{{.RepoURL}}{{else}}все проекты{{end}}</b></span>
<span>Период: <b>{{if .From}}{{dt .From}}{{else}}с начала наблюдений{{end}} — {{if .To}}{{dt .To}}{{else}}до момента формирования{{end}}</b></span>
<span>Сформирован: <b>{{dt .CreatedAt}}</b> (МСК)</span></div></header>
<div class="body">
<h2>Сводка</h2>
<div class="kpis">
 <div class="kpi"><b>{{.Checks}}</b><span>проверок</span><span class="sub">завершено {{.Completed}} · частично {{.Partial}} · ошибок {{.Failed}}</span></div>
 <div class="kpi"><b>{{.Findings}}</b><span>предупреждений в проверках</span><span class="sub">появления, а не уникальные дефекты</span></div>
 <div class="kpi"><b>{{pct (sum .True .False .WontFix) .Findings}}</b><span>с окончательным решением эксперта</span><span class="sub">{{sum .True .False .WontFix}} из {{.Findings}}; недостаточно оснований — {{.Uncertain}}</span></div>
 <div class="kpi"><b>{{.True}}</b><span>подтверждено истинных</span><span class="sub">ложных — {{.False}}; не требующих исправлений — {{.WontFix}}</span></div>
</div>

<h2>Предупреждения и экспертиза</h2>
<div class="stack" title="Распределение решений эксперта">
 <i class="c-true" style="width:{{width .True .Findings}}%"></i><i class="c-wont" style="width:{{width .WontFix .Findings}}%"></i>
 <i class="c-unsure" style="width:{{width .Uncertain .Findings}}%"></i><i class="c-false" style="width:{{width .False .Findings}}%"></i>
 <i class="c-none" style="width:{{width .Unlabeled .Findings}}%"></i></div>
<div class="legend">
 <span><i class="c-true"></i>Истинные — {{.True}} ({{pct .True .Findings}})</span>
 <span><i class="c-wont"></i>Не требуют исправлений кода — {{.WontFix}} ({{pct .WontFix .Findings}})</span>
 <span><i class="c-unsure"></i>Недостаточно оснований — {{.Uncertain}} ({{pct .Uncertain .Findings}})</span>
 <span><i class="c-false"></i>Ложные — {{.False}} ({{pct .False .Findings}})</span>
 <span><i class="c-none"></i>Без ответа — {{.Unlabeled}} ({{pct .Unlabeled .Findings}})</span></div>
<p class="note">Подсчёт по появлениям предупреждений в выбранных проверках: одно и то же предупреждение в нескольких проверках учитывается несколько раз. Это не число уникальных дефектов.</p>

<h2>Охват статическим анализом</h2>
{{if .Coverage}}<table><thead><tr><th>Проверка</th><th>Анализатор</th><th>Состояние</th><th>Разобрано</th><th class="num">Область</th><th class="num">Ошибок</th></tr></thead><tbody>
{{range .Coverage}}<tr><td><code>{{short .ScanID}}</code></td><td>{{.Analyzer}}</td><td><span class="pill p-{{lower .Status}}">{{statusRu .Status}}</span></td>
{{if .Coverage.Known}}<td><span class="bar"><span style="width:{{width .Coverage.Succeeded .Coverage.Eligible}}%"></span></span>{{pct .Coverage.Succeeded .Coverage.Eligible}}</td>
<td class="num">{{.Coverage.Succeeded}} из {{.Coverage.Eligible}} {{.Coverage.Unit}}</td><td class="num">{{.Coverage.Failed}}</td>
{{else}}<td colspan="3" class="note">данные об охвате недоступны</td>{{end}}</tr>{{end}}
</tbody></table>{{else}}<p class="note">В выбранном периоде проверок с данными об охвате нет.</p>{{end}}
<p class="note">Для Clang учитываются найденные C-файлы и успешность разбора каждой единицы трансляции. Это не покрытие строк тестами и не доказательство обнаружения всех ошибок.</p>

<h2>Работа модели разметки</h2>
<div class="kpis">
 <div class="kpi"><b>{{.MLScored}}</b><span>оценено моделью</span><span class="sub">{{pct .MLScored .Findings}} предупреждений</span></div>
 <div class="kpi"><b>{{.MLSuggestedFalse}}</b><span>предложено считать ложными</span><span class="sub">{{pct .MLSuggestedFalse .MLScored}} оценённых</span></div>
 <div class="kpi"><b>{{.MLCompared}}</b><span>сравнено с ручными решениями</span><span class="sub">окончательные собственные решения</span></div>
 <div class="kpi"><b>{{pct .MLAgreed .MLCompared}}</b><span>согласие с экспертом</span><span class="sub">{{.MLAgreed}} из {{.MLCompared}}</span></div>
</div>
{{if .Models}}<p style="margin:14px 0 6px">Версии моделей и режимы разметки:</p><div class="chips">{{range .Models}}<span class="chip">{{.}}</span>{{end}}</div>{{end}}
<p class="note">Режим в версии модели: <b>cold</b> — холодный (порог перенесён или подсказок нет), <b>warm</b> — порог по решениям эксперта в калибровочной выборке проекта, <b>hot</b> — собственная модель проекта. Наблюдаемое согласие с экспертом не является независимой оценкой качества и не подтверждает конформную гарантию; неопределённые и перенесённые решения в сравнение не включены.</p>
</div>
<div class="foot"><span>Разметка предупреждений — по п. 5.5 ГОСТ Р 71207-2024; подсказка модели — предложение для эксперта, а не решение.</span><span>Документ <code>{{.ID}}</code></span></div>
</div></body></html>`))

const pageHead = `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{block "title" .}}Мониторинг защищённости{{end}}</title><link rel="stylesheet" href="/ui/static/style.css"></head><body>
<header class="top"><a class="brand" href="/ui/">Мониторинг защищённости кодовых баз</a><nav><a href="/ui/">Проекты</a> <a href="/ui/analytics">Аналитика</a> <a href="/ui/reports">Бизнес-отчёты</a></nav></header><main>`
const pageFoot = `</main><footer>Разметка предупреждений — по п. 5.5 ГОСТ Р 71207-2024. Оценка модели — предложение для эксперта, а не решение.</footer></body></html>`

// reportListTemplate получает map: Reports — список, Repos — известные репозитории.
var reportListTemplate = template.Must(template.New("reports").Funcs(reportFuncs).Parse(pageHead + `
<h1>Бизнес-отчёты</h1>
<p class="muted">Сохранённые снимки показателей мониторинга. Каждый отчёт — неизменяемый документ на момент формирования; исходные SARIF-результаты анализаторов хранятся отдельно.</p>
<form class="card report-form" method="post" action="/ui/reports">
 <h2>Сформировать отчёт</h2>
 <div class="rf-grid">
  <label>Проект<select name="repo_url"><option value="">Все проекты</option>{{range .Repos}}<option value="{{.}}">{{.}}</option>{{end}}</select></label>
  <label>С даты<input type="date" name="from"></label>
  <label>По дату (не включая)<input type="date" name="to"></label>
  <button type="submit" class="b primary">Сформировать</button>
 </div>
</form>
{{if .Reports}}<div class="card"><table class="tbl reports-tbl"><thead><tr><th>Сформирован</th><th>Проект</th><th>Период</th><th></th></tr></thead><tbody>
{{range .Reports}}<tr><td>{{dt .created_at}}</td><td>{{if .repo_url}}<code class="path">{{.repo_url}}</code>{{else}}<span class="muted">все проекты</span>{{end}}</td>
<td class="muted small">{{if .from}}{{dt .from}}{{else}}с начала{{end}} — {{if .to}}{{dt .to}}{{else}}до формирования{{end}}</td>
<td class="actions"><a class="b" href="{{.url}}">Открыть</a> <a class="muted small" href="{{.data_url}}">данные JSON</a></td></tr>{{end}}
</tbody></table></div>{{else}}<div class="card muted">Отчётов пока нет. Сформируйте первый — по всем проектам или по одному репозиторию.</div>{{end}}
` + pageFoot))

var analyzerListTemplate = template.Must(template.New("analyzers").Funcs(reportFuncs).Parse(pageHead + `
<div class="crumbs"><a href="/ui/scans/{{.Scan.ScanID}}">← к предупреждениям запуска</a></div>
<h1>Результаты анализаторов</h1>
<p class="muted">Коммит <code>{{.Scan.CommitSHA}}</code> · {{.Scan.RepoURL}} · состояние: <span class="pill p-{{lower .Status}}">{{statusRu .Status}}</span></p>
{{with .Error}}<div class="card bad">{{.}}</div>{{end}}
<div class="card"><table class="tbl reports-tbl"><thead><tr><th>Анализатор</th><th>Состояние</th><th>Охват</th><th>Исходный ответ</th></tr></thead><tbody>
{{range .Results}}<tr><td><b>{{.Job.Analyzer}}</b></td><td><span class="pill p-{{lower .Status}}">{{statusRu .Status}}</span>{{with .Error}}<div class="small bad">{{.}}</div>{{end}}</td>
<td>{{if .Coverage.Known}}<span class="prog"><span style="width:{{width .Coverage.Succeeded .Coverage.Eligible}}%"></span></span>{{.Coverage.Succeeded}} из {{.Coverage.Eligible}} {{.Coverage.Unit}}{{if .Coverage.Failed}}<span class="small bad"> · ошибок {{.Coverage.Failed}}</span>{{end}}{{else}}<span class="muted">не определён</span>{{end}}</td>
<td>{{if .Reports}}<a class="b" href="/artifacts/analyzer-results/{{$.Scan.ScanID}}/{{.Job.Analyzer}}">Скачать SARIF</a>{{else}}<span class="muted">ответ отсутствует</span>{{end}}</td></tr>{{end}}
</tbody></table></div>
<p class="muted small">Это машинные ответы анализаторов. <a href="/ui/reports">Бизнес-отчёты</a> содержат отдельный снимок показателей мониторинга.</p>
` + pageFoot))

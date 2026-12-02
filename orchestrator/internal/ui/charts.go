package ui

import (
	"fmt"
	"html"
	"html/template"
	"math"
	"strings"
)

// Графики страницы аналитики — SVG, построенный на сервере: без JavaScript-библиотек
// и внешних ресурсов (закрытый контур). Цвета задаются классами .s1….s5 и .sn в
// style.css (отдельные значения для светлой и тёмной темы); подсказка при наведении —
// элемент <title> у каждой метки; у каждого графика есть табличное представление.

type chartSeries struct {
	Name   string
	Class  string // s1…s5 | sn
	Values []int
}

const (
	chartW    = 760.0
	padL      = 44.0
	padR      = 40.0
	padT      = 12.0
	padB      = 28.0
	gridLines = 4
)

func niceMax(v int) float64 {
	if v <= 4 {
		return 4
	}
	p := math.Pow(10, math.Floor(math.Log10(float64(v))))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if m*p >= float64(v) {
			return m * p
		}
	}
	return 10 * p
}

func esc(s string) string { return html.EscapeString(s) }

// axes рисует горизонтальную сетку, подписи оси Y и редкие подписи оси X.
func axes(b *strings.Builder, labels []string, maxV, h float64, x func(i int) float64) {
	plotH := h - padT - padB
	for k := 0; k <= gridLines; k++ {
		v := maxV * float64(k) / gridLines
		y := padT + plotH - plotH*float64(k)/gridLines
		fmt.Fprintf(b, `<line class="grid" x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f"/>`, padL, chartW-padR, y, y)
		fmt.Fprintf(b, `<text class="ax" x="%.1f" y="%.1f" text-anchor="end">%s</text>`, padL-6, y+4, fmtInt(int(v)))
	}
	step := int(math.Ceil(float64(len(labels)) / 6))
	if step < 1 {
		step = 1
	}
	for i := 0; i < len(labels); i += step {
		fmt.Fprintf(b, `<text class="ax" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`, x(i), h-8, esc(labels[i]))
	}
}

func fmtInt(v int) string {
	s := fmt.Sprint(v)
	if len(s) <= 3 {
		return s
	}
	var out []string
	for len(s) > 3 {
		out = append([]string{s[len(s)-3:]}, out...)
		s = s[:len(s)-3]
	}
	return strings.Join(append([]string{s}, out...), " ")
}

// lineChart — линии по запускам на одной оси; подпись последнего значения у конца линии.
func lineChart(labels []string, series []chartSeries, h float64, aria string) template.HTML {
	maxV := 0
	for _, s := range series {
		for _, v := range s.Values {
			maxV = max(maxV, v)
		}
	}
	top := niceMax(maxV)
	plotW, plotH := chartW-padL-padR, h-padT-padB
	n := len(labels)
	x := func(i int) float64 {
		if n <= 1 {
			return padL + plotW/2
		}
		return padL + plotW*float64(i)/float64(n-1)
	}
	y := func(v int) float64 { return padT + plotH - plotH*float64(v)/top }
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %.0f %.0f" role="img" aria-label="%s">`, chartW, h, esc(aria))
	axes(&b, labels, top, h, x)
	for _, s := range series {
		var pts []string
		for i, v := range s.Values {
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", x(i), y(v)))
		}
		fmt.Fprintf(&b, `<polyline class="ln %s" points="%s"/>`, s.Class, strings.Join(pts, " "))
		for i, v := range s.Values {
			fmt.Fprintf(&b, `<g class="pt"><circle class="hit" cx="%.1f" cy="%.1f" r="9"/><circle class="dot %s" cx="%.1f" cy="%.1f" r="4"/><title>%s — %s: %s</title></g>`,
				x(i), y(v), s.Class, x(i), y(v), esc(labels[i]), esc(s.Name), fmtInt(v))
		}
		if n > 0 {
			last := s.Values[n-1]
			fmt.Fprintf(&b, `<text class="dl" x="%.1f" y="%.1f">%s</text>`, x(n-1)+8, y(last)+4, fmtInt(last))
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// stackedBars — столбцы по запускам, сегменты разделены зазором цвета поверхности.
func stackedBars(labels []string, series []chartSeries, h float64, aria string) template.HTML {
	n := len(labels)
	maxV := 0
	for i := 0; i < n; i++ {
		t := 0
		for _, s := range series {
			t += s.Values[i]
		}
		maxV = max(maxV, t)
	}
	top := niceMax(maxV)
	plotW, plotH := chartW-padL-padR, h-padT-padB
	slot := plotW / float64(max(n, 1))
	bw := math.Min(28, slot*0.7)
	x := func(i int) float64 { return padL + slot*float64(i) + slot/2 }
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %.0f %.0f" role="img" aria-label="%s">`, chartW, h, esc(aria))
	axes(&b, labels, top, h, x)
	for i := 0; i < n; i++ {
		base := 0
		for _, s := range series {
			v := s.Values[i]
			if v == 0 {
				continue
			}
			y1 := padT + plotH - plotH*float64(base+v)/top
			hh := plotH * float64(v) / top
			fmt.Fprintf(&b, `<rect class="seg %s" x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2"><title>%s — %s: %s</title></rect>`,
				s.Class, x(i)-bw/2, y1, bw, math.Max(hh, 1), esc(labels[i]), esc(s.Name), fmtInt(v))
			base += v
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

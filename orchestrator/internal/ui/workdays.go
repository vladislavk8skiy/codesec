package ui

import "time"

// Рабочие дни для сроков ГОСТ Р 71207-2024 (п. 5.8: просмотр предупреждений
// при анализе ПО целиком — не позже 10 рабочих дней после анализа, при
// анализе изменённых частей — не позже 3). Рабочими считаются пн–пт;
// праздничные дни не учитываются (упрощение, указывается в интерфейсе).

// addWorkdays — момент через n рабочих дней после t.
func addWorkdays(t time.Time, n int) time.Time {
	for n > 0 {
		t = t.AddDate(0, 0, 1)
		if isWorkday(t) {
			n--
		}
	}
	return t
}

// workdaysBetween — число рабочих дней, начавшихся после from и не позже to
// (0, если to раньше from).
func workdaysBetween(from, to time.Time) int {
	n := 0
	for d := from.AddDate(0, 0, 1); !d.After(to); d = d.AddDate(0, 0, 1) {
		if isWorkday(d) {
			n++
		}
	}
	return n
}

func isWorkday(t time.Time) bool {
	wd := t.Weekday()
	return wd != time.Saturday && wd != time.Sunday
}

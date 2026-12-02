package ui

import (
	"testing"
	"time"
)

func TestWorkdays(t *testing.T) {
	fri := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) // пятница
	if got := addWorkdays(fri, 1); got.Weekday() != time.Monday || got.Day() != 2 {
		t.Errorf("пятница + 1 раб. день = %v", got)
	}
	if got := addWorkdays(fri, 10); got.Format("2006-01-02") != "2026-11-13" {
		t.Errorf("пятница + 10 раб. дней = %v", got.Format("2006-01-02"))
	}
	if n := workdaysBetween(fri, fri.AddDate(0, 0, 7)); n != 5 {
		t.Errorf("неделя = %d раб. дней", n)
	}
	if n := workdaysBetween(fri, fri.AddDate(0, 0, -1)); n != 0 {
		t.Errorf("обратный интервал = %d", n)
	}
}

package compare

import (
	"testing"

	"codesec-monitor/internal/domain"
)

func fp(id, print string, l domain.Label) domain.Finding {
	return domain.Finding{ID: id, Fingerprint: print, Label: l}
}

func TestDiff(t *testing.T) {
	base := []domain.Finding{
		fp("b1", "A", domain.LabelUncertain),
		fp("b2", "B", domain.LabelFalsePositive),
		fp("b3", "C", domain.LabelNone), // исправлено
	}
	head := []domain.Finding{
		fp("h1", "A", domain.LabelUncertain),     // осталось
		fp("h2", "B", domain.LabelFalsePositive), // осталось, ложное — скрыть
		fp("h3", "D", domain.LabelNone),          // новое
		fp("h4", "", domain.LabelNone),           // без отпечатка — новое
	}
	r := Diff(base, head)
	if len(r.New) != 2 || r.New[0].ID != "h3" || r.New[1].ID != "h4" {
		t.Errorf("New = %+v", r.New)
	}
	if len(r.Fixed) != 1 || r.Fixed[0].ID != "b3" {
		t.Errorf("Fixed = %+v", r.Fixed)
	}
	if len(r.Unchanged) != 1 || r.Unchanged[0].ID != "h1" {
		t.Errorf("Unchanged = %+v", r.Unchanged)
	}
	if r.HiddenFalsePositives != 1 {
		t.Errorf("HiddenFalsePositives = %d", r.HiddenFalsePositives)
	}
}

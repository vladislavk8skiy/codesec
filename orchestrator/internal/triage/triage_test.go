package triage

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/mlclient"
	"codesec-monitor/internal/scanners"
)

// Тесты работают с настоящим ML-сервисом (ml-service/server.py с моделью,
// обученной на наборе из ml-service/data). Адрес — ML_SERVICE_ADDR; без него
// тест с моделью пропускается.

func findings(t *testing.T) []domain.Finding {
	t.Helper()
	data, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := scanners.FromSARIF(data, "s", "/repo", "../sarif/testdata/src")
	if err != nil {
		t.Fatal(err)
	}
	sg, err := os.ReadFile("../sarif/testdata/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	more, err := scanners.FromSARIF(sg, "s", "", "../sarif/testdata")
	if err != nil {
		t.Fatal(err)
	}
	return append(fs, more...)
}

func TestApplyWithMLService(t *testing.T) {
	addr := os.Getenv("ML_SERVICE_ADDR")
	if addr == "" {
		t.Skip("ML_SERVICE_ADDR не задан")
	}
	c, err := mlclient.Dial(addr, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out := New(c).Apply(context.Background(), "s", findings(t))
	// В обучающем наборе (ml-service/data) есть core.NullDereference от clang,
	// но нет проверки alpha.security.taint.TaintPropagation и нет semgrep:
	// такие предупреждения модель не оценивает.
	for _, f := range out {
		if f.Analyzer == "clang" && f.RuleID == "core.NullDereference" {
			if !f.MLScored || f.MLPTrue < 0 || f.MLPTrue > 1 || f.ModelVersion == "" ||
				(f.MLSuggestion != domain.LabelTruePositive && f.MLSuggestion != domain.LabelFalsePositive) {
				t.Errorf("%s %s:%d не оценено: %+v", f.RuleID, f.FilePath, f.Line, f)
			}
		} else if f.MLScored {
			t.Errorf("%s %s оценено, хотя модель на этом не обучалась", f.Analyzer, f.RuleID)
		}
	}
}

// Недоступный ML-сервис: предупреждения сохраняются без оценки.
func TestApplyMLUnavailable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // порт свободен, сервиса на нём нет
	c, err := mlclient.Dial(addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out := New(c).Apply(context.Background(), "s", findings(t))
	for _, f := range out {
		if f.MLScored || f.MLSuggestion != "" {
			t.Errorf("без ML-сервиса оценки быть не должно: %+v", f)
		}
	}
}

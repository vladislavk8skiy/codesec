package db

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"codesec-monitor/internal/domain"
)

// Тест на настоящем PostgreSQL: POSTGRES_TEST_DSN (отдельная пустая база —
// таблицы очищаются). Без переменной тест пропускается.
func testRepo(t *testing.T) *Repository {
	t.Helper()
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN не задан")
	}
	conn, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	// миграции должны проходить повторно (выполняются при каждом старте)
	for i := 0; i < 2; i++ {
		if err := Migrate(conn); err != nil {
			t.Fatalf("миграции, проход %d: %v", i+1, err)
		}
	}
	if _, err := conn.Exec(`TRUNCATE scans CASCADE`); err != nil {
		t.Fatal(err)
	}
	return NewRepository(conn)
}

func scanWith(t *testing.T, r *Repository, repo string, fs ...domain.Finding) string {
	t.Helper()
	ctx := context.Background()
	id := uuid.NewString()
	if err := r.CreateScan(ctx, domain.Scan{ID: id, RepoURL: repo, CommitSHA: "c", Status: domain.ScanStatusRunning, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for i := range fs {
		fs[i].ID, fs[i].ScanID, fs[i].Type, fs[i].CreatedAt = uuid.NewString(), id, domain.FindingTypeSAST, time.Now()
	}
	if err := r.InsertFindings(ctx, fs); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRepositoryLifecycle(t *testing.T) {
	r := testRepo(t)
	ctx := context.Background()
	flow := []domain.FlowStep{{FilePath: "a.c", Line: 3}, {FilePath: "a.c", Line: 7}}

	s1 := scanWith(t, r, "repo",
		domain.Finding{Fingerprint: "A:0", Analyzer: "clang", RawSeverity: "HIGH", DataFlow: flow,
			CodeLine: "free(p);", FlowLines: 2, MLScored: true, MLPTrue: 0.3, MLSuggestion: domain.LabelFalsePositive, ModelVersion: "v"},
		domain.Finding{Fingerprint: "B:0", Analyzer: "clang", RawSeverity: "MEDIUM"},
	)
	fs, err := r.ListFindings(ctx, s1)
	if err != nil || len(fs) != 2 {
		t.Fatalf("ListFindings: %v, %d", err, len(fs))
	}
	if fs[0].Fingerprint != "A:0" || !fs[0].MLScored || fs[0].MLPTrue != 0.3 || len(fs[0].DataFlow) != 2 || fs[0].CodeLine != "free(p);" {
		t.Errorf("чтение не совпало с записью: %+v", fs[0])
	}
	if fs[1].MLScored {
		t.Errorf("B без оценки, прочитано %+v", fs[1])
	}

	if err := r.SetLabel(ctx, fs[0].ID, domain.LabelFalsePositive, domain.LabelSourceManual, strptr("")); err != nil {
		t.Fatal(err)
	}
	if err := r.SetLabel(ctx, uuid.NewString(), domain.LabelTruePositive, domain.LabelSourceManual, strptr("")); err != ErrNotFound {
		t.Errorf("разметка несуществующего: %v", err)
	}
	sum, err := r.Summary(ctx, s1)
	if err != nil || sum.Total != 2 || sum.Labeled != 1 || sum.Scored != 1 || sum.SuggestedFalse != 1 || sum.UnlabeledCritical != 0 {
		t.Errorf("Summary = %+v, %v", sum, err)
	}

	const comment = "Недостаточно сведений о поведении аппаратуры"
	if err := r.SetLabel(ctx, fs[0].ID, domain.LabelUncertain, domain.LabelSourceManual, strptr(comment)); err != nil {
		t.Fatal(err)
	}
	f, err := r.GetFinding(ctx, fs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Label != domain.LabelUncertain || f.LabelComment != comment {
		t.Fatalf("сомнение не сохранено: %+v", f)
	}
	sum, err = r.Summary(ctx, s1)
	if err != nil || sum.Labeled != 0 || sum.Uncertain != 1 || sum.UnlabeledCritical != 1 {
		t.Fatalf("сомнение ошибочно завершает разметку: %+v, %v", sum, err)
	}
	projects, err := r.ListProjects(ctx)
	if err != nil || len(projects) != 1 || projects[0].LastUnlabeled != 2 || projects[0].LastUncertain != 1 {
		t.Fatalf("сводка проекта: %+v, %v", projects, err)
	}
	rows, err := r.ListScans(ctx, "repo")
	if err != nil || len(rows) != 1 || rows[0].Labeled != 0 || rows[0].Uncertain != 1 {
		t.Fatalf("сводка запусков: %+v, %v", rows, err)
	}

	// следующий запуск того же репозитория: разметка переносится по отпечатку
	s2 := scanWith(t, r, "repo", domain.Finding{Fingerprint: "A:0"}, domain.Finding{Fingerprint: "C:0"})
	n, err := r.InheritLabels(ctx, s2)
	if err != nil || n != 1 {
		t.Fatalf("InheritLabels = %d, %v", n, err)
	}
	// другой репозиторий с тем же отпечатком разметку не получает
	s3 := scanWith(t, r, "other", domain.Finding{Fingerprint: "A:0"})
	if n, _ := r.InheritLabels(ctx, s3); n != 0 {
		t.Errorf("разметка перенесена между репозиториями: %d", n)
	}
	history, err := r.FingerprintHistory(ctx, "repo", "A:0")
	if err != nil || len(history) != 2 || history[0].LabelComment != comment {
		t.Fatalf("история сомнения: %+v, %v", history, err)
	}
	fs2, _ := r.ListFindings(ctx, s2)
	for _, f := range fs2 {
		if f.Fingerprint == "A:0" && (f.Label != domain.LabelUncertain || f.LabelSource != domain.LabelSourceInherited || f.LabelComment != comment) {
			t.Errorf("A:0 во втором запуске: %s/%s", f.Label, f.LabelSource)
		}
	}

	if err := r.SetLabel(ctx, fs[0].ID, domain.LabelTruePositive, domain.LabelSourceManual, strptr("Подтверждено разбором кода")); err != nil {
		t.Fatal(err)
	}
	sum, err = r.Summary(ctx, s1)
	if err != nil || sum.Labeled != 1 || sum.Uncertain != 0 || sum.UnlabeledCritical != 0 {
		t.Fatalf("решение после сомнения: %+v, %v", sum, err)
	}
	// Кнопка решения в строке таблицы не передаёт пояснение: оно сохраняется.
	if err := r.SetLabel(ctx, fs[0].ID, domain.LabelFalsePositive, domain.LabelSourceManual, nil); err != nil {
		t.Fatal(err)
	}
	if f, err = r.GetFinding(ctx, fs[0].ID); err != nil || f.Label != domain.LabelFalsePositive || f.LabelComment != "Подтверждено разбором кода" {
		t.Fatalf("решение без поля пояснения стёрло пояснение: %+v, %v", f, err)
	}
	// Пустое пояснение, переданное явно, очищает его.
	if err := r.SetLabel(ctx, fs[0].ID, domain.LabelTruePositive, domain.LabelSourceManual, strptr("")); err != nil {
		t.Fatal(err)
	}
	if f, err = r.GetFinding(ctx, fs[0].ID); err != nil || f.LabelComment != "" {
		t.Fatalf("явно пустое пояснение не очищено: %+v, %v", f, err)
	}
	if err := r.SetLabel(ctx, fs[0].ID, domain.LabelNone, domain.LabelSourceManual, strptr("не сохранять")); err != nil {
		t.Fatal(err)
	}
	f, err = r.GetFinding(ctx, fs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Label != domain.LabelNone || f.LabelSource != domain.LabelSourceNone || f.LabelComment != "" {
		t.Fatalf("снятие разметки не очистило пояснение: %+v", f)
	}
	if err := r.SetLabel(ctx, fs[0].ID, domain.Label("invalid"), domain.LabelSourceManual, strptr("")); err == nil {
		t.Fatal("недопустимая метка принята")
	}
}

func TestGetFindingErrors(t *testing.T) {
	r := testRepo(t)
	id := uuid.NewString()

	t.Run("not found", func(t *testing.T) {
		f, err := r.GetFinding(context.Background(), id)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("ожидалась ErrNotFound, получено: %v", err)
		}
		if f.ID != "" {
			t.Fatalf("при отсутствии записи возвращено предупреждение: %+v", f)
		}
	})

	t.Run("canceled query", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := r.GetFinding(ctx, id)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ожидалась отмена запроса, получено: %v", err)
		}
		if errors.Is(err, ErrNotFound) {
			t.Fatal("отмена запроса ошибочно представлена как отсутствие записи")
		}
	})
}

func strptr(s string) *string { return &s }

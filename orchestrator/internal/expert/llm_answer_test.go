package expert

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/events"
)

func TestLLMAnswerValidation(t *testing.T) {
	ok := events.Score{Scored: true, LLMVerdict: "FALSE", LLMConfidence: 4, LLMGuardLine: " if (!p) return; ", LLMReasoning: "a\x00b \xff"}
	a := llmAnswer(ok)
	if a.Verdict != "FALSE" || a.Confidence != 4 || a.GuardLine != "if (!p) return;" || a.Reasoning != "ab �" {
		t.Fatalf("%+v", a)
	}
	for _, s := range []events.Score{
		{Scored: false, LLMVerdict: "REAL", LLMReasoning: "x"}, // без оценки
		{Scored: true, LLMVerdict: "MAYBE", LLMReasoning: "x"}, // неизвестный вердикт
		{Scored: true, LLMReasoning: "x"},                      // прежний формат / CatBoost
	} {
		if got := llmAnswer(s); got != (llmAnswerFields{}) {
			t.Errorf("%+v → %+v", s, got)
		}
	}
	if a := llmAnswer(events.Score{Scored: true, LLMVerdict: "REAL", LLMConfidence: 9}); a.Confidence != 0 {
		t.Errorf("уверенность вне 1–5 сохранена: %d", a.Confidence)
	}
	long := llmAnswer(events.Score{Scored: true, LLMVerdict: "REAL", LLMReasoning: strings.Repeat("я", 5000), LLMGuardLine: strings.Repeat("g", 900)})
	if utf8.RuneCountInString(long.Reasoning) != maxLLMReasoning || len(long.GuardLine) != maxLLMGuardLine || !utf8.ValidString(long.Reasoning) {
		t.Errorf("ограничение длины: %d, %d", utf8.RuneCountInString(long.Reasoning), len(long.GuardLine))
	}
}

// Запись оценок в экспертную БД (POSTGRES_TEST_DSN): новый формат сохраняет ответ
// модели, прежний — очищает его; прежние строки читаются без ошибок.
func TestApplyScoreWithDB(t *testing.T) {
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN не задан")
	}
	conn, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`TRUNCATE scans CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := db.NewRepository(conn)
	ctx := context.Background()
	scanID, findingID := uuid.NewString(), uuid.NewString()
	if err := repo.CreateScan(ctx, domain.Scan{ID: scanID, RepoURL: "r", CommitSHA: "c", Status: domain.ScanStatusRunning, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertFindings(ctx, []domain.Finding{{ID: findingID, ScanID: scanID, Type: domain.FindingTypeSAST, Fingerprint: "A", CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	// строка до появления полей: значения NULL читаются как пустые
	f, err := repo.GetFinding(ctx, findingID)
	if err != nil || f.LLMReasoning != "" || f.LLMConfidence != 0 {
		t.Fatalf("прежняя строка: %v %+v", err, f)
	}
	apply := func(s events.Score) domain.Finding {
		t.Helper()
		s.FindingID = findingID
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck
		if err := applyScore(ctx, tx, scanID, "m/cold", s); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		f, err := repo.GetFinding(ctx, findingID)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f = apply(events.Score{Scored: true, PTrue: 0.1, Suggestion: "false_positive", LLMVerdict: "FALSE", LLMConfidence: 4,
		LLMGuardLine: "if (!p) return;", LLMReasoning: "<script>x</script>\x00 Проверка выше."})
	if !f.MLScored || f.LLMVerdict != "FALSE" || f.LLMConfidence != 4 || f.LLMGuardLine != "if (!p) return;" || f.LLMReasoning != "<script>x</script> Проверка выше." {
		t.Fatalf("новый формат: %+v", f)
	}
	f = apply(events.Score{Scored: true, PTrue: 0.4, Suggestion: ""}) // прежний формат / оценка CatBoost
	if f.MLPTrue != 0.4 || f.LLMVerdict != "" || f.LLMConfidence != 0 || f.LLMGuardLine != "" || f.LLMReasoning != "" {
		t.Fatalf("прежний формат должен очистить ответ модели: %+v", f)
	}
	var null sql.NullString
	if err := conn.QueryRow(`SELECT llm_reasoning FROM findings WHERE id=$1`, findingID).Scan(&null); err != nil || null.Valid {
		t.Fatalf("пустое обоснование хранится как NULL: %v %+v", err, null)
	}
	// InsertFindings/ListFindings переносят поля (используется интерфейсом и тестами)
	other := domain.Finding{ID: uuid.NewString(), ScanID: scanID, Type: domain.FindingTypeSAST, Fingerprint: "B", CreatedAt: time.Now(),
		MLScored: true, MLPTrue: 0.9, LLMVerdict: "REAL", LLMConfidence: 5, LLMGuardLine: "NONE", LLMReasoning: "Проверки нет."}
	if err := repo.InsertFindings(ctx, []domain.Finding{other}); err != nil {
		t.Fatal(err)
	}
	if g, err := repo.GetFinding(ctx, other.ID); err != nil || g.LLMVerdict != "REAL" || g.LLMConfidence != 5 || g.LLMGuardLine != "NONE" || g.LLMReasoning != "Проверки нет." {
		t.Fatalf("InsertFindings: %v %+v", err, g)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := applyScore(ctx, tx, scanID, "", events.Score{FindingID: uuid.NewString(), LLMVerdict: "REAL"}); err == nil {
		t.Fatal("оценка неизвестного предупреждения принята")
	}
}

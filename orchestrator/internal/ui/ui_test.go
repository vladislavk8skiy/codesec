package ui

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"codesec-monitor/internal/api"
	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
)

func TestTemplatesParse(t *testing.T) {
	if _, err := New(nil, nil); err != nil {
		t.Fatal(err)
	}
}

// Страницы и разметка на настоящем PostgreSQL (POSTGRES_TEST_DSN).
func TestPagesWithDB(t *testing.T) {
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
	const repoURL = "https://example.org/team/demo"

	mkScan := func(started time.Time, fs ...domain.Finding) string {
		id := uuid.NewString()
		fin := started.Add(time.Minute)
		if err := repo.CreateScan(ctx, domain.Scan{ID: id, RepoURL: repoURL, CommitSHA: "abc123", Status: domain.ScanStatusRunning, StartedAt: started}); err != nil {
			t.Fatal(err)
		}
		for i := range fs {
			fs[i].ID, fs[i].ScanID, fs[i].Type, fs[i].CreatedAt = uuid.NewString(), id, domain.FindingTypeSAST, fin
		}
		if err := repo.InsertFindings(ctx, fs); err != nil {
			t.Fatal(err)
		}
		if err := repo.UpdateScanStatus(ctx, id, domain.ScanStatusCompleted, "", true); err != nil {
			t.Fatal(err)
		}
		return id
	}
	leak := domain.Finding{Fingerprint: "L:0", Analyzer: "clang", RuleID: "unix.Malloc", Title: "Potential memory leak",
		FilePath: "a.c", Line: 3, RawSeverity: "MEDIUM", CodeLine: "}",
		CodeContext: []domain.SourceLine{{N: 2, Text: "p = malloc(1);"}, {N: 3, Text: "}"}},
		DataFlow:    []domain.FlowStep{{FilePath: "a.c", Line: 2, Message: "Memory is allocated", Code: "p = malloc(1);"}},
		MLScored:    true, MLPTrue: 0.42, MLSuggestion: domain.LabelFalsePositive, ModelVersion: "v2.0.0",
		LLMVerdict: "FALSE", LLMConfidence: 3, LLMGuardLine: "NONE", LLMReasoning: "Освобождения нет. <img src=x onerror=alert(1)>"}
	s1 := mkScan(time.Now().Add(-48*time.Hour), leak)
	s2 := mkScan(time.Now().Add(-time.Hour), leak,
		domain.Finding{Fingerprint: "N:0", Analyzer: "semgrep", RuleID: "r", Title: "Новое", FilePath: "b.c", Line: 7, RawSeverity: "HIGH"})

	h, err := New(repo, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := api.NewServer(nil, repo, nil).Mux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	get := func(path string, want ...string) string {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d\n%s", path, resp.StatusCode, b.String())
		}
		for _, w := range want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s: нет %q", path, w)
			}
		}
		return b.String()
	}

	get("/ui/", "team/demo", "Срок разметки", "запусков: 2")
	get("/ui/project?repo="+url.QueryEscape(repoURL), "сравнить с предыдущим", "abc123")
	get("/ui/scans/"+s2, "Potential memory leak", "вероятно ложное", "0.420", "нет оценки", "semgrep (1)")
	get("/ui/scans/"+s2, "Режим разметки по анализаторам", "из 19", "нет оценок")
	get("/ui/analytics?repo="+repoURL, "Аналитика по репозиториям", `<svg class="chart"`, "Перенос разметки", "unix.Malloc")
	get("/ui/analytics", "Аналитика по репозиториям")
	get("/ui/scans/"+s2+"?analyzer=semgrep", "Новое")
	if body := get("/ui/scans/" + s2 + "?analyzer=semgrep"); strings.Contains(body, "Potential memory leak") {
		t.Errorf("фильтр по анализатору не сработал")
	}
	get("/ui/scans/"+s1+"/diff/"+s2, "Новое", "новых")

	fs, err := repo.ListFindings(ctx, s2)
	if err != nil {
		t.Fatal(err)
	}
	var leakID string
	for _, f := range fs {
		if f.Fingerprint == "L:0" {
			leakID = f.ID
		}
	}
	card := get("/ui/findings/"+leakID, "p = malloc(1);", "Memory is allocated", "История в запусках", "v2.0.0",
		"Обоснование языковой модели", "уверенность 3 из 5", "Освобождения нет. &lt;img src=x onerror=alert(1)&gt;")
	if strings.Contains(card, "<img src=x") {
		t.Error("обоснование модели выведено без экранирования")
	}

	// разметка через htmx: возвращается обновлённая строка таблицы
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/findings/"+leakID+"/label",
		strings.NewReader("label=false_positive"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b := new(bytes.Buffer)
	_, _ = b.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(b.String(), `id="f-`+leakID+`"`) || !strings.Contains(b.String(), "lbl-false_positive") {
		t.Errorf("ответ на разметку: %d %s", resp.StatusCode, b.String())
	}
	f, err := repo.GetFinding(ctx, leakID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Label != domain.LabelFalsePositive || f.LabelSource != domain.LabelSourceManual {
		t.Errorf("разметка не сохранилась: %s/%s", f.Label, f.LabelSource)
	}

	// Карточка: сомнение с пояснением; текст должен безопасно экранироваться.
	comment := "Недостаточно сведений <script>alert(1)</script>"
	form := url.Values{"label": {"uncertain"}, "view": {"card"}, "comment": {comment}}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/ui/findings/"+leakID+"/label", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b.Reset()
	_, _ = b.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(b.String(), "lbl-uncertain") || !strings.Contains(b.String(), "&lt;script&gt;") || strings.Contains(b.String(), "<script>alert(1)</script>") {
		t.Fatalf("карточка сомнения: %d %s", resp.StatusCode, b.String())
	}
	f, err = repo.GetFinding(ctx, leakID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Label != domain.LabelUncertain || f.LabelComment != comment {
		t.Fatalf("сохранение пояснения: %+v", f)
	}
	get("/ui/findings/"+leakID, `title="Есть основания считать, что описанная анализатором ошибка возможна"`, `title="Есть основания считать, что описанная ошибка в данном контексте невозможна"`, `title="Оснований для однозначного решения пока недостаточно"`, "недостаточно оснований", `name="comment"`, "&lt;script&gt;")
	get("/ui/scans/"+s2+"?status=uncertain", "Potential memory leak", `title="Оснований для однозначного решения пока недостаточно"`)
	get("/ui/scans/"+s2+"?status=pending", "Potential memory leak", "Новое")
	if body := get("/ui/scans/" + s2 + "?status=labeled"); strings.Contains(body, "Potential memory leak") {
		t.Error("сомнение показано как принятое решение")
	}
	get("/scans/"+s2+"/findings", `"label":"uncertain"`, `"label_comment":`, `"labeled":0`, `"uncertain":1`,
		`"llm_verdict":"FALSE"`, `"llm_confidence":3`, `"llm_reasoning":"Освобождения нет.`)
	get("/ui/", "из них «недостаточно оснований»: 1")

	// API: ответ можно записать, пересмотреть и снять; неизвестная метка отклоняется.
	for _, tc := range []struct {
		body    string
		status  int
		want    domain.Label
		comment string
	}{
		{`{"label":"uncertain","comment":"API: требуется проверка"}`, 200, domain.LabelUncertain, "API: требуется проверка"},
		{`{"label":"invalid"}`, 400, domain.LabelUncertain, "API: требуется проверка"},
		{`{"label":"true_positive","comment":"Подтверждено"}`, 200, domain.LabelTruePositive, "Подтверждено"},
		{`{"label":"","comment":"не сохранять"}`, 200, domain.LabelNone, ""},
	} {
		req, _ = http.NewRequest(http.MethodPut, srv.URL+"/findings/"+leakID+"/label", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("API %s: %d", tc.body, resp.StatusCode)
		}
		f, err = repo.GetFinding(ctx, leakID)
		if err != nil {
			t.Fatal(err)
		}
		if f.Label != tc.want || f.LabelComment != tc.comment {
			t.Fatalf("API сохранение: %+v", f)
		}
	}

	resp, _ = http.Get(srv.URL + "/ui/findings/" + uuid.NewString())
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("несуществующее предупреждение: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

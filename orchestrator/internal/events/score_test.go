package events

import (
	"encoding/json"
	"strings"
	"testing"
)

// Артефакт ml-scores: прежний формат (без ответа языковой модели, с полями,
// которые оркестратор не читает) и новый формат разбираются одинаково.
func TestScoreArtifactOldAndNewFormat(t *testing.T) {
	old := `[{"finding_id":"a","scored":true,"p_true":0.1,"suggestion":"false_positive","model_version":"m/cold","p_llm":0.1,"p_catboost":0.4},
	{"finding_id":"b","scored":false,"p_true":0.0,"suggestion":""}]`
	var scores []Score
	if err := json.Unmarshal([]byte(old), &scores); err != nil {
		t.Fatal(err)
	}
	if len(scores) != 2 || scores[0].PTrue != 0.1 || scores[0].ModelVersion != "m/cold" ||
		scores[0].LLMVerdict != "" || scores[0].LLMConfidence != 0 || scores[0].LLMReasoning != "" || scores[0].LLMGuardLine != "" {
		t.Fatalf("прежний формат: %+v", scores)
	}
	current := `[{"finding_id":"a","scored":true,"p_true":0.1,"suggestion":"false_positive","p_llm":0.1,
	"llm_verdict":"FALSE","llm_confidence":4,"llm_guard_line":"if (!p) return;","llm_reasoning":"Проверка выше."}]`
	scores = nil
	if err := json.Unmarshal([]byte(current), &scores); err != nil {
		t.Fatal(err)
	}
	if s := scores[0]; s.LLMVerdict != "FALSE" || s.LLMConfidence != 4 || s.LLMGuardLine != "if (!p) return;" || s.LLMReasoning != "Проверка выше." {
		t.Fatalf("новый формат: %+v", s)
	}
	// оценка без ответа языковой модели сериализуется без новых полей
	b, err := json.Marshal(Score{FindingID: "a", Scored: true, PTrue: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "llm_") {
		t.Fatalf("лишние поля: %s", b)
	}
}

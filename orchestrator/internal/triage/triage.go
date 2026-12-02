// Package triage проставляет предупреждениям оценку модели разметки
// (ГОСТ Р 71207-2024, п. 8.6). Модель только предлагает разметку; решение
// по каждому предупреждению остаётся за экспертом (п. 5.5).
package triage

import (
	"context"
	"log"

	"codesec-monitor/gen/mlscoring"
	"codesec-monitor/internal/domain"
)

// Scorer — ML-сервис (mlclient.Client).
type Scorer interface {
	ScoreBatch(ctx context.Context, scanID string, findings []domain.Finding) (*mlscoring.BatchScoreResponse, error)
}

type Triager struct{ ml Scorer }

func New(ml Scorer) *Triager { return &Triager{ml: ml} }

// Apply оценивает предупреждения SAST. Если ML-сервис недоступен,
// предупреждения сохраняются без оценки (MLScored = false): подменять
// модель эвристикой модуль не должен.
func (t *Triager) Apply(ctx context.Context, scanID string, findings []domain.Finding) []domain.Finding {
	var idx []int
	var batch []domain.Finding
	for i, f := range findings {
		if f.Type == domain.FindingTypeSAST {
			idx = append(idx, i)
			batch = append(batch, f)
		}
	}
	if len(batch) == 0 {
		return findings
	}
	resp, err := t.ml.ScoreBatch(ctx, scanID, batch)
	if err != nil {
		log.Printf("scan %s: ML-сервис недоступен, предупреждения сохраняются без оценки: %v", scanID, err)
		return findings
	}
	byID := make(map[string]*mlscoring.FindingScore, len(resp.Scores))
	for _, s := range resp.Scores {
		byID[s.FindingId] = s
	}
	scored := 0
	for _, i := range idx {
		s, ok := byID[findings[i].ID]
		if !ok || !s.Scored {
			continue
		}
		findings[i].MLScored = true
		findings[i].MLPTrue = s.PTruePositive
		findings[i].MLSuggestion = domain.Label(s.SuggestedLabel)
		findings[i].ModelVersion = resp.ModelVersion
		scored++
	}
	log.Printf("scan %s: модель %s оценила %d из %d предупреждений (порог %.4f, целевая полнота истинных %.2f)",
		scanID, resp.ModelVersion, scored, len(batch), resp.Threshold, resp.TargetRecall)
	return findings
}

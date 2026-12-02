// Package events defines versioned contracts shared by autonomous services.
package events

import (
	"encoding/json"
	"fmt"
	"time"

	"codesec-monitor/internal/domain"
	"github.com/google/uuid"
)

const (
	ScanRequested       = "scan.requested"
	ScanStarted         = "scan.started"
	AnalyzerRequested   = "analyzer.requested"
	AnalyzerCompleted   = "analyzer.completed"
	AnalysisCompleted   = "analysis.completed"
	ScoreRequested      = "ml.score.requested"
	ScoreCompleted      = "ml.score.completed"
	LabelChanged        = "expert.label.changed"
	BusinessReportReady = "business.report.ready"
)

var Topics = []string{ScanRequested, ScanStarted, AnalyzerRequested + ".clang", AnalyzerRequested + ".semgrep", AnalyzerRequested + ".gitleaks", AnalyzerCompleted, AnalysisCompleted, ScoreRequested, ScoreCompleted, LabelChanged, BusinessReportReady}

type Event struct {
	ID            string          `json:"id"`
	SchemaVersion int             `json:"schema_version"`
	Type          string          `json:"type"`
	Source        string          `json:"source"`
	CorrelationID string          `json:"correlation_id"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Data          json.RawMessage `json:"data"`
}

func New(kind, source, correlation, key string, data any) (Event, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return Event{}, err
	}
	return Event{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(kind+":"+correlation+":"+key)).String(), SchemaVersion: 1, Type: kind, Source: source, CorrelationID: correlation, OccurredAt: time.Now().UTC(), Data: b}, nil
}

func (e Event) Validate() error {
	if _, err := uuid.Parse(e.ID); err != nil {
		return fmt.Errorf("event id: %w", err)
	}
	if e.SchemaVersion != 1 || e.Source == "" || e.CorrelationID == "" || e.OccurredAt.IsZero() || !json.Valid(e.Data) {
		return fmt.Errorf("invalid event envelope")
	}
	for _, t := range Topics {
		if e.Type == t {
			return nil
		}
	}
	return fmt.Errorf("unsupported event type %q", e.Type)
}

type Artifact struct {
	Kind        string `json:"kind"`
	Bucket      string `json:"bucket"`
	Key         string `json:"key"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
}

type GitLabRef struct {
	ProjectID    int64  `json:"project_id"`
	Ref          string `json:"ref"`
	MergeRequest int    `json:"merge_request,omitempty"`
}

type ScanRequest struct {
	ScanID      string     `json:"scan_id"`
	RepoURL     string     `json:"repo_url"`
	CommitSHA   string     `json:"commit_sha"`
	RequestedAt time.Time  `json:"requested_at"`
	Analyzers   []string   `json:"analyzers"`
	GitLab      *GitLabRef `json:"gitlab,omitempty"`
	Import      *Artifact  `json:"import,omitempty"`
	SourceRoot  string     `json:"source_root,omitempty"`
}

type AnalyzerJob struct {
	Scan     ScanRequest `json:"scan"`
	TaskID   string      `json:"task_id"`
	Analyzer string      `json:"analyzer"`
}

type Coverage struct {
	Unit      string `json:"unit"`
	Eligible  int    `json:"eligible"`
	Attempted int    `json:"attempted"`
	Succeeded int    `json:"succeeded"`
	Failed    int    `json:"failed"`
	Known     bool   `json:"known"`
}

type AnalyzerResult struct {
	Job        AnalyzerJob `json:"job"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
	Reports    []Artifact  `json:"reports"`
	Findings   Artifact    `json:"findings"`
	Coverage   Coverage    `json:"coverage"`
	FinishedAt time.Time   `json:"finished_at"`
}

type AnalysisResult struct {
	Scan       ScanRequest      `json:"scan"`
	Status     string           `json:"status"`
	Error      string           `json:"error,omitempty"`
	Results    []AnalyzerResult `json:"results"`
	Findings   Artifact         `json:"findings"`
	FinishedAt time.Time        `json:"finished_at"`
}

type ScoreRequest struct {
	Scan     ScanRequest `json:"scan"`
	Findings Artifact    `json:"findings"`
}

type Score struct {
	FindingID  string  `json:"finding_id"`
	Scored     bool    `json:"scored"`
	PTrue      float64 `json:"p_true"`
	Suggestion string  `json:"suggestion"`
	// ModelVersion — версия и режим для этого предупреждения ("…/cold" и т. п.);
	// пусто — используется версия результата целиком.
	ModelVersion string `json:"model_version,omitempty"`
	// Ответ языковой модели, если оценку p_true дала она: вердикт REAL/FALSE,
	// уверенность 1–5, процитированная строка-«защита» и обоснование. Поля
	// необязательны: в артефактах ml-scores до 26.11.2026 и в оценках без языковой
	// модели их нет. Текст — недоверенный ответ внешней модели.
	LLMVerdict    string `json:"llm_verdict,omitempty"`
	LLMConfidence int    `json:"llm_confidence,omitempty"`
	LLMGuardLine  string `json:"llm_guard_line,omitempty"`
	LLMReasoning  string `json:"llm_reasoning,omitempty"`
}

type ScoreResult struct {
	Scan               ScanRequest `json:"scan"`
	Status             string      `json:"status"`
	Error              string      `json:"error,omitempty"`
	ModelVersion       string      `json:"model_version"`
	CalibrationVersion string      `json:"calibration_version"`
	Threshold          float64     `json:"threshold"`
	Alpha              float64     `json:"alpha"`
	Scores             Artifact    `json:"scores"`
}

type Feedback struct {
	FindingID   string         `json:"finding_id"`
	ScanID      string         `json:"scan_id"`
	Fingerprint string         `json:"fingerprint"`
	RepoURL     string         `json:"repo_url"`
	Label       domain.Label   `json:"label"`
	Comment     string         `json:"comment"`
	Revision    int64          `json:"revision"`
	Finding     domain.Finding `json:"finding"`
	ChangedAt   time.Time      `json:"changed_at"`
}

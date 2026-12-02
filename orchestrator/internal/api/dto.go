package api

import "codesec-monitor/internal/domain"

type createScanRequest struct {
	RepoURL   string `json:"repo_url"`
	CommitSHA string `json:"commit_sha"`
}

type createScanResponse struct {
	ScanID string `json:"scan_id"`
	Status string `json:"status"`
}

type scanStatusResponse struct {
	ScanID     string  `json:"scan_id"`
	RepoURL    string  `json:"repo_url"`
	CommitSHA  string  `json:"commit_sha"`
	Source     string  `json:"source"`
	Status     string  `json:"status"`
	Error      string  `json:"error,omitempty"`
	StartedAt  string  `json:"started_at"`
	FinishedAt *string `json:"finished_at,omitempty"`
}

type findingDTO struct {
	ID              string            `json:"id"`
	Type            string            `json:"type"`
	Analyzer        string            `json:"analyzer,omitempty"`
	AnalyzerVersion string            `json:"analyzer_version,omitempty"`
	RuleID          string            `json:"rule_id"`
	Title           string            `json:"title"`
	FilePath        string            `json:"file_path"`
	Line            int               `json:"line"`
	Language        string            `json:"language,omitempty"`
	CWE             string            `json:"cwe,omitempty"`
	Severity        string            `json:"severity"`
	CodeLine        string            `json:"code_line,omitempty"`
	DataFlow        []domain.FlowStep `json:"data_flow,omitempty"`
	Fingerprint     string            `json:"fingerprint,omitempty"`
	Label           string            `json:"label,omitempty"`
	LabelSource     string            `json:"label_source,omitempty"`
	LabelComment    string            `json:"label_comment,omitempty"`
	// Оценка модели разметки; пусто, если модель неприменима или недоступна.
	MLPTrue      *float64 `json:"ml_p_true_positive,omitempty"`
	MLSuggestion string   `json:"ml_suggestion,omitempty"`
	ModelVersion string   `json:"model_version,omitempty"`
	// Ответ языковой модели, если оценку дала она (вердикт REAL/FALSE, уверенность
	// 1–5, процитированная строка, обоснование). Недоверенный текст внешней модели.
	LLMVerdict    string `json:"llm_verdict,omitempty"`
	LLMConfidence int    `json:"llm_confidence,omitempty"`
	LLMGuardLine  string `json:"llm_guard_line,omitempty"`
	LLMReasoning  string `json:"llm_reasoning,omitempty"`
}

type summaryDTO struct {
	Total             int `json:"total"`
	Labeled           int `json:"labeled"`
	Uncertain         int `json:"uncertain"`
	Scored            int `json:"ml_scored"`
	SuggestedFalse    int `json:"ml_suggested_false_positive"`
	UnlabeledCritical int `json:"unlabeled_high_or_critical"`
}

type findingsResponse struct {
	ScanID   string       `json:"scan_id"`
	Status   string       `json:"status"`
	Summary  summaryDTO   `json:"summary"`
	Findings []findingDTO `json:"findings"`
}

func toFindingDTO(f domain.Finding) findingDTO {
	d := findingDTO{
		ID:              f.ID,
		Type:            string(f.Type),
		Analyzer:        f.Analyzer,
		AnalyzerVersion: f.AnalyzerVersion,
		RuleID:          f.RuleID,
		Title:           f.Title,
		FilePath:        f.FilePath,
		Line:            f.Line,
		Language:        f.Language,
		CWE:             f.CWE,
		Severity:        f.RawSeverity,
		CodeLine:        f.CodeLine,
		DataFlow:        f.DataFlow,
		Fingerprint:     f.Fingerprint,
		Label:           string(f.Label),
		LabelSource:     string(f.LabelSource),
		LabelComment:    f.LabelComment,
	}
	if f.MLScored {
		p := f.MLPTrue
		d.MLPTrue = &p
		d.MLSuggestion = string(f.MLSuggestion)
		d.ModelVersion = f.ModelVersion
		d.LLMVerdict = f.LLMVerdict
		d.LLMConfidence = f.LLMConfidence
		d.LLMGuardLine = f.LLMGuardLine
		d.LLMReasoning = f.LLMReasoning
	}
	return d
}

type importSARIFResponse struct {
	ScanID    string `json:"scan_id"`
	Findings  int    `json:"findings"`
	Inherited int    `json:"labels_inherited"`
}

type setLabelRequest struct {
	Label string `json:"label"`
	// Comment == nil: поле не передано, сохранённое пояснение не меняется.
	Comment *string `json:"comment"`
}

type diffResponse struct {
	BaseScanID           string       `json:"base_scan_id"`
	HeadScanID           string       `json:"head_scan_id"`
	NewCount             int          `json:"new_count"`
	FixedCount           int          `json:"fixed_count"`
	UnchangedCount       int          `json:"unchanged_count"`
	HiddenFalsePositives int          `json:"hidden_false_positives"`
	New                  []findingDTO `json:"new"`
	Fixed                []findingDTO `json:"fixed"`
}

func toDTOs(fs []domain.Finding) []findingDTO {
	out := make([]findingDTO, 0, len(fs))
	for _, f := range fs {
		out = append(out, toFindingDTO(f))
	}
	return out
}

package scanners

import (
	"context"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/sarif"
)

// SemgrepScanner — адаптер над Semgrep OSS. Результаты принимаются в SARIF
// (общий путь приёма, см. пакет sarif), с путями данных (--dataflow-traces).
type SemgrepScanner struct {
	// RulesConfig — путь к набору правил Semgrep (YAML) или его реестровый
	// идентификатор (например, "p/c"). По умолчанию — локальный набор
	// rules/semgrep/custom-rules.yaml, без обращения к Semgrep Registry.
	RulesConfig string
}

func NewSemgrepScanner(rulesConfig string) *SemgrepScanner {
	if rulesConfig == "" {
		rulesConfig = "rules/semgrep/custom-rules.yaml"
	}
	return &SemgrepScanner{RulesConfig: rulesConfig}
}

func (s *SemgrepScanner) Name() string             { return "semgrep" }
func (s *SemgrepScanner) Type() domain.FindingType { return domain.FindingTypeSAST }

func (s *SemgrepScanner) Scan(ctx context.Context, scanID, repoPath string) ([]domain.Finding, error) {
	out, err := runCapture(ctx, "semgrep",
		"--config", s.RulesConfig,
		"--sarif",
		"--dataflow-traces",
		"--quiet",
		"--no-git-ignore",
		"--metrics=off",
		"--disable-version-check",
		repoPath,
	)
	if err != nil {
		return nil, err
	}
	return FromSARIF(out, scanID, repoPath, repoPath)
}

// FromSARIF приводит SARIF-документ любого анализатора к находкам модуля.
// repoRoot — префикс путей в SARIF; sourceDir — рабочая копия для отпечатков
// (оба могут быть пустыми, см. sarif.Options).
func FromSARIF(data []byte, scanID, repoRoot, sourceDir string) ([]domain.Finding, error) {
	log, err := sarif.Parse(data)
	if err != nil {
		return nil, err
	}
	return sarif.ToFindings(log, sarif.Options{ScanID: scanID, RepoRoot: repoRoot, SourceDir: sourceDir}), nil
}

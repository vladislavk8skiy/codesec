package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/sarif"
)

// GitleaksScanner — адаптер поиска секретов в коде поверх gitleaks
// (вспомогательная мера, ГОСТ Р 56939-2024, п. 5.15).
type GitleaksScanner struct{}

func NewGitleaksScanner() *GitleaksScanner { return &GitleaksScanner{} }

func (s *GitleaksScanner) Name() string             { return "gitleaks" }
func (s *GitleaksScanner) Type() domain.FindingType { return domain.FindingTypeSecret }

// gitleaksFinding — элемент JSON-массива, который выдаёт
// `gitleaks detect --report-format json --report-path <file>`.
type gitleaksFinding struct {
	Description string  `json:"Description"`
	StartLine   int     `json:"StartLine"`
	File        string  `json:"File"`
	RuleID      string  `json:"RuleID"`
	Fingerprint string  `json:"Fingerprint"`
	Match       string  `json:"Match"`
	Entropy     float64 `json:"Entropy"`
}

func (s *GitleaksScanner) Scan(ctx context.Context, scanID, repoPath string) ([]domain.Finding, error) {
	// gitleaks (в отличие от semgrep) не пишет JSON-отчёт в
	// stdout при "--report-path -" в текущей стабильной версии CLI, поэтому
	// отчёт пишется во временный файл и вычитывается после завершения.
	tmpFile, err := os.CreateTemp("", "gitleaks-report-*.json")
	if err != nil {
		return nil, fmt.Errorf("не удалось создать временный файл отчёта gitleaks: %w", err)
	}
	reportPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(reportPath)

	if _, err := exec.LookPath("gitleaks"); err != nil {
		return nil, fmt.Errorf("сканер %q не найден в PATH: %w", "gitleaks", err)
	}

	cmd := exec.CommandContext(ctx, "gitleaks",
		"detect",
		"--source", repoPath,
		"--no-git",
		"--report-format", "json",
		"--report-path", reportPath,
		"--exit-code", "1",
	)
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			// находки есть — не ошибка выполнения
		} else {
			return nil, fmt.Errorf("gitleaks: %w", err)
		}
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать отчёт gitleaks: %w", err)
	}

	return parseGitleaksOutput(raw, scanID, repoPath)
}

// parseGitleaksOutput разбирает JSON-отчёт gitleaks в находки (отдельно от
// Scan, чтобы разбор проверялся тестом на реальном отчёте).
func parseGitleaksOutput(raw []byte, scanID, repoPath string) ([]domain.Finding, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}

	var parsed []gitleaksFinding
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	findings := make([]domain.Finding, 0, len(parsed))
	for _, f := range parsed {
		findings = append(findings, domain.Finding{
			ID:          uuid.NewString(),
			ScanID:      scanID,
			Type:        domain.FindingTypeSecret,
			RuleID:      f.RuleID,
			Title:       "Обнаружен секрет: " + f.RuleID,
			Description: f.Description,
			FilePath:    strings.TrimPrefix(f.File, repoPath+"/"),
			Line:        f.StartLine,
			RawSeverity: "CRITICAL",
			Analyzer:    "gitleaks",
			// Fingerprint самого gitleaks содержит абсолютный путь рабочей
			// копии, который меняется от запуска к запуску; поэтому отпечаток
			// строится так же, как для SARIF, по найденному фрагменту.
			Fingerprint: sarif.FingerprintFor("gitleaks", f.RuleID,
				strings.TrimPrefix(f.File, repoPath+"/"), f.Match),
			CreatedAt: now,
		})
	}
	return findings, nil
}

// Package scanners содержит адаптеры анализаторов, которые модуль запускает
// сам: semgrep (результаты через общий путь SARIF) и gitleaks (секреты).
// Каждый адаптер реализует интерфейс Scanner и приводит вывод инструмента к
// domain.Finding. Анализаторы, запускаемые вне модуля (например, в CI),
// подключаются импортом SARIF без адаптера.
package scanners

import (
	"context"

	"codesec-monitor/internal/domain"
)

// Scanner — единый интерфейс адаптера сканирования.
type Scanner interface {
	// Name возвращает человекочитаемое имя адаптера (для логов и статусов).
	Name() string
	// Type возвращает тип находок, которые производит адаптер.
	Type() domain.FindingType
	// Scan запускает анализ репозитория по пути repoPath и возвращает
	// нормализованные находки. scanID проставляется в каждую находку.
	Scan(ctx context.Context, scanID, repoPath string) ([]domain.Finding, error)
}

// Registry — набор адаптеров, используемых Orchestrator'ом при выполнении скана.
type Registry struct {
	scanners []Scanner
}

// NewRegistry собирает реестр из переданных адаптеров.
func NewRegistry(scanners ...Scanner) *Registry {
	return &Registry{scanners: scanners}
}

func (r *Registry) All() []Scanner {
	return r.scanners
}

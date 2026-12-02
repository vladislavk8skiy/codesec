// Package orchestrator управляет запуском анализа: получение исходного кода
// нужного коммита, параллельный запуск адаптеров, оценка предупреждений
// моделью разметки, сохранение и перенос разметки из прошлых запусков.
package orchestrator

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"codesec-monitor/internal/db"
	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/sarif"
	"codesec-monitor/internal/scanners"
	"codesec-monitor/internal/triage"
)

type Orchestrator struct {
	registry     *scanners.Registry
	triager      *triage.Triager
	repo         *db.Repository
	workspaceDir string
}

func New(registry *scanners.Registry, triager *triage.Triager, repo *db.Repository, workspaceDir string) *Orchestrator {
	return &Orchestrator{
		registry:     registry,
		triager:      triager,
		repo:         repo,
		workspaceDir: workspaceDir,
	}
}

// StartScan создаёт запись о запуске и выполняет его в фоне: API сразу
// возвращает scan_id, статус опрашивается через GET /scans/{id}.
func (o *Orchestrator) StartScan(ctx context.Context, repoURL, commitSHA string) (string, error) {
	scanID := uuid.NewString()
	scan := domain.Scan{
		ID:        scanID,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
		Status:    domain.ScanStatusPending,
		StartedAt: time.Now().UTC(),
	}
	if err := o.repo.CreateScan(ctx, scan); err != nil {
		return "", fmt.Errorf("создание записи скана: %w", err)
	}

	go o.run(context.Background(), scanID, repoURL, commitSHA)

	return scanID, nil
}

func (o *Orchestrator) run(ctx context.Context, scanID, repoURL, commitSHA string) {
	if err := o.repo.UpdateScanStatus(ctx, scanID, domain.ScanStatusRunning, "", false); err != nil {
		log.Printf("scan %s: не удалось обновить статус на RUNNING: %v", scanID, err)
	}

	repoPath, cleanup, err := o.fetchRepo(ctx, repoURL, commitSHA, scanID)
	if err != nil {
		o.fail(ctx, scanID, fmt.Errorf("получение исходного кода: %w", err))
		return
	}
	defer cleanup()

	// Фиксируем фактический коммит: без него результаты запусков нельзя
	// сопоставлять между собой (ГОСТ Р 71207-2024, пп. 8.8–8.9).
	if sha, err := headSHA(ctx, repoPath); err != nil {
		log.Printf("scan %s: не удалось определить коммит: %v", scanID, err)
	} else if err := o.repo.SetScanCommit(ctx, scanID, sha); err != nil {
		log.Printf("scan %s: не удалось сохранить коммит: %v", scanID, err)
	}

	findings := o.runScannersConcurrently(ctx, scanID, repoPath)

	scored := o.triager.Apply(ctx, scanID, findings)

	if err := o.repo.InsertFindings(ctx, scored); err != nil {
		o.fail(ctx, scanID, fmt.Errorf("сохранение находок: %w", err))
		return
	}
	o.inheritLabels(ctx, scanID)

	if err := o.repo.UpdateScanStatus(ctx, scanID, domain.ScanStatusCompleted, "", true); err != nil {
		log.Printf("scan %s: не удалось обновить статус на COMPLETED: %v", scanID, err)
	}
	log.Printf("scan %s: завершён, найдено %d находок", scanID, len(scored))
}

// ImportResult — итог импорта SARIF.
type ImportResult = domain.ImportResult

// ImportSARIF принимает результаты внешнего анализатора в SARIF (например,
// из CI) как отдельный запуск: нормализует, оценивает, сохраняет и переносит
// разметку из прошлых запусков того же репозитория.
//
// Для устойчивых отпечатков модуль получает исходный код того же коммита
// (git clone repoURL, checkout commitSHA). Если это не удалось, импорт всё
// равно выполняется, но отпечатки строятся без кода (см. sarif.Options).
// srcRoot — префикс путей в SARIF (каталог, где запускался анализатор);
// если не задан, пути сопоставляются с рабочей копией по окончанию.
func (o *Orchestrator) ImportSARIF(ctx context.Context, repoURL, commitSHA, srcRoot string, data []byte) (ImportResult, error) {
	scanID := uuid.NewString()
	if _, err := sarif.Parse(data); err != nil {
		return ImportResult{}, err
	}
	var sourceDir string
	if commitSHA != "" {
		dir, cleanup, err := o.fetchRepo(ctx, repoURL, commitSHA, scanID)
		if err != nil {
			log.Printf("scan %s: исходный код для отпечатков недоступен: %v", scanID, err)
		} else {
			defer cleanup()
			sourceDir = dir
		}
	}
	findings, err := scanners.FromSARIF(data, scanID, srcRoot, sourceDir)
	if err != nil {
		return ImportResult{}, err
	}
	now := time.Now().UTC()
	scan := domain.Scan{
		ID: scanID, RepoURL: repoURL, CommitSHA: commitSHA,
		Status: domain.ScanStatusRunning, StartedAt: now, Source: "sarif-import",
	}
	if err := o.repo.CreateScan(ctx, scan); err != nil {
		return ImportResult{}, fmt.Errorf("создание записи скана: %w", err)
	}
	scored := o.triager.Apply(ctx, scanID, findings)
	if err := o.repo.InsertFindings(ctx, scored); err != nil {
		o.fail(ctx, scanID, fmt.Errorf("сохранение находок: %w", err))
		return ImportResult{}, err
	}
	inherited := o.inheritLabels(ctx, scanID)
	if err := o.repo.UpdateScanStatus(ctx, scanID, domain.ScanStatusCompleted, "", true); err != nil {
		return ImportResult{}, err
	}
	log.Printf("scan %s: импортирован SARIF, %d предупреждений, разметка перенесена для %d", scanID, len(scored), inherited)
	return ImportResult{ScanID: scanID, Findings: len(scored), Inherited: inherited}, nil
}

func (o *Orchestrator) inheritLabels(ctx context.Context, scanID string) int {
	n, err := o.repo.InheritLabels(ctx, scanID)
	if err != nil {
		log.Printf("scan %s: перенос разметки: %v", scanID, err)
		return 0
	}
	if n > 0 {
		log.Printf("scan %s: разметка перенесена из прошлых запусков для %d предупреждений", scanID, n)
	}
	return n
}

// runScannersConcurrently запускает адаптеры параллельно; ошибка одного
// адаптера не прерывает запуск.
func (o *Orchestrator) runScannersConcurrently(ctx context.Context, scanID, repoPath string) []domain.Finding {
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		all []domain.Finding
	)

	for _, sc := range o.registry.All() {
		wg.Add(1)
		go func(sc scanners.Scanner) {
			defer wg.Done()
			findings, err := sc.Scan(ctx, scanID, repoPath)
			if err != nil {
				log.Printf("scan %s: адаптер %s завершился с ошибкой: %v", scanID, sc.Name(), err)
				return
			}
			mu.Lock()
			all = append(all, findings...)
			mu.Unlock()
			log.Printf("scan %s: адаптер %s нашёл %d находок", scanID, sc.Name(), len(findings))
		}(sc)
	}

	wg.Wait()
	return all
}

// fetchRepo клонирует репозиторий во временную директорию воркспейса и
// переключается на нужный коммит. Возвращает функцию очистки.
func (o *Orchestrator) fetchRepo(ctx context.Context, repoURL, commitSHA, scanID string) (string, func(), error) {
	dest := filepath.Join(o.workspaceDir, scanID)
	if err := os.MkdirAll(o.workspaceDir, 0o755); err != nil {
		return "", nil, err
	}

	cloneCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(cloneCtx, "git", "clone", "--quiet", repoURL, dest)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("git clone: %w (%s)", err, string(out))
	}

	if commitSHA != "" {
		checkout := exec.CommandContext(cloneCtx, "git", "-C", dest, "checkout", "--quiet", commitSHA)
		if out, err := checkout.CombinedOutput(); err != nil {
			return "", nil, fmt.Errorf("git checkout %s: %w (%s)", commitSHA, err, string(out))
		}
	}

	cleanup := func() {
		if err := os.RemoveAll(dest); err != nil {
			log.Printf("scan %s: не удалось очистить воркспейс %s: %v", scanID, dest, err)
		}
	}
	return dest, cleanup, nil
}

func (o *Orchestrator) fail(ctx context.Context, scanID string, cause error) {
	log.Printf("scan %s: ошибка выполнения: %v", scanID, cause)
	if err := o.repo.UpdateScanStatus(ctx, scanID, domain.ScanStatusFailed, cause.Error(), true); err != nil {
		log.Printf("scan %s: не удалось обновить статус на FAILED: %v", scanID, err)
	}
}

// headSHA возвращает хеш коммита, на котором стоит рабочая копия.
func headSHA(ctx context.Context, repoPath string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "-C", repoPath, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
